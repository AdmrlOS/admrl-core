package relay

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	relayservice "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/qdynamicsco/admrl-core/api/core"
	"github.com/qdynamicsco/admrl-core/libp2p/routing/redis"
	"github.com/qdynamicsco/admrl-core/logger"
	"github.com/qdynamicsco/admrl-core/shared"
)

// --- Relay‐specific notifier & state ---

// managedEdgeState stores info about an edge actively connected to THIS relay.
type managedEdgeState struct {
	// relayCircuitAddrs are the specific circuit addresses *this relay* provides for the edge.
	// These are the addresses this relay is responsible for adding/removing from Redis.
	relayCircuitAddrs []ma.Multiaddr
	// lastSuccessfulPing tracks active health from relay to edge.
	lastSuccessfulPing time.Time
	// consecutivePingFailures counts failed active_pings from relay to edge.
	consecutivePingFailures int
}

type RelayEdgeNotifier struct {
	ctx     context.Context
	cancel  context.CancelFunc
	host    host.Host // This relay host
	manager *redis.RedisManager
	// extraAddrs are preferred public addresses for this relay (e.g. from DNS).
	extraAddrs []ma.Multiaddr

	mu           sync.Mutex
	managedEdges map[peer.ID]*managedEdgeState // Key: EdgeID

	refreshTicker *time.Ticker
	wg            sync.WaitGroup
}

func newRelayEdgeNotifier(parentCtx context.Context, h host.Host, m *redis.RedisManager, extraAddrStrings []string) *RelayEdgeNotifier {
	ctx, cancel := context.WithCancel(parentCtx)

	var extraAddrs []ma.Multiaddr
	for _, s := range extraAddrStrings {
		addr, err := ma.NewMultiaddr(s)
		if err != nil {
			logger.Warn("[relay-edge-notifier] Failed to parse extra address, skipping", "addr", s, "error", err)
			continue
		}
		extraAddrs = append(extraAddrs, addr)
	}

	return &RelayEdgeNotifier{
		ctx:          ctx,
		cancel:       cancel,
		host:         h,
		manager:      m,
		extraAddrs:   extraAddrs,
		managedEdges: make(map[peer.ID]*managedEdgeState),
	}
}

func (ren *RelayEdgeNotifier) Start() {
	ren.refreshTicker = time.NewTicker(shared.RelayEdgeRefreshInterval)
	ren.wg.Add(1)
	go ren.activeMaintenanceLoop() // Renamed from refreshLoop
}

// activeMaintenanceLoop actively pings connected edges and updates/prunes their merged PeerInfo in Redis.
func (ren *RelayEdgeNotifier) activeMaintenanceLoop() {
	defer ren.wg.Done()
	ticker := time.NewTicker(shared.RelayEdgeRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ren.ctx.Done():
			return
		case <-ticker.C:
			// take one snapshot
			ren.mu.Lock()
			snaps := make([]struct {
				id    peer.ID
				addrs []ma.Multiaddr
			}, 0, len(ren.managedEdges))
			for pid, st := range ren.managedEdges {
				snaps = append(snaps, struct {
					id    peer.ID
					addrs []ma.Multiaddr
				}{pid, append([]ma.Multiaddr(nil), st.relayCircuitAddrs...)})
			}
			ren.mu.Unlock()

			// process without holding the lock
			for _, s := range snaps {
				ren.processEdge(s.id, s.addrs)
			}
		}
	}
}

// updateEdgeRegistrationInRedis performs a read-modify-write operation to merge this relay's circuit addresses into an edge's registration.
// This ensures that concurrent updates from multiple relays don't overwrite each other's addresses. The operation is wrapped
// in a retry loop to handle potential transaction conflicts, making it effectively atomic.
func (ren *RelayEdgeNotifier) updateEdgeRegistrationInRedis(edgeID peer.ID, relayCircuitAddrsForEdge []ma.Multiaddr) {
	// Use context.Background() as parent to prevent cancellation during shutdown
	regCtx, cancel := context.WithTimeout(context.Background(), shared.DefaultNetworkTimeout*2)
	defer cancel()

	relayCircuitAddrsStr := shared.MultiaddrsToStrings(relayCircuitAddrsForEdge)
	// Sort to ensure consistent string comparison
	sort.Strings(relayCircuitAddrsStr)

	var lastErr error
	const maxRetries = 3
	for attempt := 0; attempt < maxRetries; attempt++ {
		// Add random jitter (0 to 25ms)
		time.Sleep(time.Duration(rand.Intn(25)) * time.Millisecond)

		// 1. Fetch current data.
		existingPI, err := ren.manager.GetPeerByID(regCtx, edgeID)

		// --- OPTIMIZATION START ---
		if err == nil {
			// Check if we need to refresh based on TTL.
			// If the record is fresh (e.g. updated in the last 90 seconds) AND addresses match, skip write.
			ttlThreshold := shared.PeerTTL / 2
			isStale := time.Since(existingPI.UpdatedAt) > ttlThreshold

			if !isStale {
				// Check if addresses match our expectations
				existingMap := make(map[string]struct{}, len(existingPI.Addresses))
				for _, a := range existingPI.Addresses {
					existingMap[a] = struct{}{}
				}

				allPresent := true
				for _, required := range relayCircuitAddrsStr {
					if _, ok := existingMap[required]; !ok {
						allPresent = false
						break
					}
				}

				// If not stale and all our circuit addresses are present, we can skip the write.
				if allPresent {
					return
				}
			}
		}
		// --- OPTIMIZATION END ---

		currentAddrs := []string{}
		if err == nil {
			currentAddrs = existingPI.Addresses
		}

		// 2. Merge addresses, ensuring uniqueness.
		addrSet := make(map[string]struct{}, len(currentAddrs)+len(relayCircuitAddrsStr))
		for _, addr := range currentAddrs {
			addrSet[addr] = struct{}{}
		}
		for _, addr := range relayCircuitAddrsStr {
			addrSet[addr] = struct{}{}
		}
		mergedAddrs := make([]string, 0, len(addrSet))
		for addr := range addrSet {
			mergedAddrs = append(mergedAddrs, addr)
		}

		// 3. Attempt to write...
		lastErr = ren.manager.AddOrKeepPeerAddrs(regCtx, edgeID, ren.host.ID(), mergedAddrs)
		if lastErr == nil {
			return // Success
		}

		// Retry only on transaction conflict errors.
		if strings.Contains(lastErr.Error(), "redis: transaction failed") {
			logger.Info("[relay-edge-notifier] Redis transaction conflict on update, retrying...", "edgeID", edgeID, "attempt", attempt+1)
			if attempt < maxRetries-1 {
				// Simple backoff 50ms, 100ms...
				time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
				continue
			}
		} else {
			// For non-conflict errors, fail and log immediately.
			logger.Warn("[relay-edge-notifier] Failed to write merged edge addrs", "edgeID", edgeID, "err", lastErr)
			return
		}
	}

	logger.Warn("[relay-edge-notifier] Failed to write merged edge addrs after multiple retries", "edgeID", edgeID, "err", lastErr)
}

// handleEdgeDisconnect is called when an edge disconnects or fails active health checks.
// We always remove it from managedEdges, then clean up in Redis.
func (ren *RelayEdgeNotifier) handleEdgeDisconnect(edgeID peer.ID, relayAddrs []ma.Multiaddr) {
	ren.mu.Lock()
	delete(ren.managedEdges, edgeID)
	ren.mu.Unlock()

	logger.Info("[relay-edge-notifier] Handling disconnect for edge", "edgeID", edgeID)
	ctx, cancel := context.WithTimeout(context.Background(), shared.DefaultNetworkTimeout*2)
	defer cancel()

	addrsToRemove := shared.MultiaddrsToStrings(relayAddrs)
	var lastErr error
	const maxRetries = 5
	for attempt := range maxRetries {
		// Add random jitter (0 to 25ms)
		time.Sleep(time.Duration(rand.Intn(25)) * time.Millisecond)

		lastErr = ren.manager.RemovePeerAddrs(ctx, edgeID, ren.host.ID(), addrsToRemove)
		if lastErr == nil {
			return // Success
		}
		// Retry only on transaction conflict errors.
		if strings.Contains(lastErr.Error(), "redis: transaction failed") {
			logger.Info("[relay-edge-notifier] Redis transaction conflict on update, retrying...", "edgeID", edgeID, "attempt", attempt+1)
			if attempt < maxRetries-1 {
				// Simple backoff 50ms, 100ms...
				time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
				continue
			}
		} else {
			// For non-conflict errors, fail and log immediately.
			logger.Warn("[relay-edge-notifier] Failed to remove edge addrs", "edgeID", edgeID, "err", lastErr)
			return
		}
	}
	logger.Warn("[relay-edge-notifier] Failed to remove edge addrs after multiple retries", "edgeID", edgeID, "err", lastErr)
}

func (ren *RelayEdgeNotifier) Close() {
	ren.cancel()
	if ren.refreshTicker != nil {
		ren.refreshTicker.Stop()
	}
	ren.wg.Wait()
	logger.Info("[relay-edge-notifier] Closed.")
}

// Listen: No-op for this notifier.
func (ren *RelayEdgeNotifier) Listen(net network.Network, maddr ma.Multiaddr) {}

// ListenClose: No-op for this notifier.
func (ren *RelayEdgeNotifier) ListenClose(net network.Network, maddr ma.Multiaddr) {}

// Connected: called when a new peer connects to this relay host.
func (ren *RelayEdgeNotifier) Connected(_ network.Network, conn network.Conn) {
	edgeID := conn.RemotePeer()
	if edgeID == ren.host.ID() {
		return
	} // Self connection

	// FIX: run asynchronously
	go func(c network.Conn, eid peer.ID) {

		remoteAddr := conn.RemoteMultiaddr().String()
		protocol := "TCP"
		if strings.Contains(remoteAddr, "quic") || strings.Contains(remoteAddr, "udp") {
			protocol = "UDP (QUIC)"
		}

		logger.Info("Connection Opened",
			"peer", conn.RemotePeer().ShortString(),
			"addr", remoteAddr,
			"proto", protocol,
			"direction", conn.Stat().Direction.String(),
		)

		// We need x milliseconds to allow the backend time to write its record to Redis before we check it.
		time.Sleep(500 * time.Millisecond)

		// Check if the connecting peer is a known backend.
		checkCtx, cancelCheck := context.WithTimeout(ren.ctx, 2*time.Second)
		peerInfo, err := ren.manager.GetPeerByID(checkCtx, eid)
		cancelCheck()

		// We ONLY stop if we successfully found a record AND that record's role is "backend".
		if err == nil && peerInfo.Role == shared.RoleBackend {
			logger.Debug("[relay-edge-notifier] Connected peer is a known backend, skipping edge processing", "peerID", edgeID)
			return
		}

		addrs := ren.buildRelayCircuitAddrs(eid)
		if len(addrs) == 0 {
			logger.Warn("[relay-edge-notifier] no circuit addrs for edge", "edgeID", edgeID)
			return
		}
		logger.Info("[relay-edge-notifier] Edge connected, preparing registration", "edgeID", edgeID, "myCircuitAddrsCount", len(addrs))

		// Add to local managed list and trigger initial Redis update
		ren.mu.Lock()
		ren.managedEdges[eid] = &managedEdgeState{
			relayCircuitAddrs:       addrs,
			lastSuccessfulPing:      time.Now(),
			consecutivePingFailures: 0,
		}
		ren.mu.Unlock()

		ren.updateEdgeRegistrationInRedis(eid, addrs)
	}(conn, edgeID)
}

// Disconnected: libp2p's notification that a connection was terminated.
func (ren *RelayEdgeNotifier) Disconnected(nynet network.Network, conn network.Conn) {
	remotePeerID := conn.RemotePeer()
	if remotePeerID == ren.host.ID() {
		return
	}

	logger.Info("Connection Closed", "peer", conn.RemotePeer().ShortString())

	ren.mu.Lock()
	state, exists := ren.managedEdges[remotePeerID]
	ren.mu.Unlock()

	if exists {
		logger.Info("[relay-edge-notifier] Edge passively disconnected (libp2p event)", "edgeID", remotePeerID)
		ren.handleEdgeDisconnect(remotePeerID, state.relayCircuitAddrs) // false: passive disconnect
	} else {
		// logger.Debug("[relay-edge-notifier] Peer disconnected (was not a managed edge or already handled)", "peerID", remotePeerID)
	}
}

// Closed: No-op for this notifier.
func (ren *RelayEdgeNotifier) Closed(net network.Network) {}

// isPublicMultiaddr checks if a multiaddress is likely a public, directly dialable address
// (i.e., does not explicitly rely on p2p-circuit).
func isPublicMultiaddr(addr ma.Multiaddr) bool {
	isCircuit := false
	ma.ForEach(addr, func(c ma.Component) bool {
		if c.Protocol().Code == ma.P_CIRCUIT {
			isCircuit = true
			return false // Stop iteration
		}
		return true
	})
	return !isCircuit
}

// isRelayedViaHostMultiaddr checks if a multiaddress is a circuit address relayed through the given hostID.
func isRelayedViaHostMultiaddr(addr ma.Multiaddr, hostID peer.ID) bool {
	var prevProtCode int
	var prevVal []byte // Stores RawValue of the previous component
	isRelayed := false

	ma.ForEach(addr, func(c ma.Component) bool {
		curProtCode := c.Protocol().Code

		if curProtCode == ma.P_CIRCUIT {
			// We found a p2p-circuit component.
			// Check if the *immediately preceding* component was a P_P2P component
			// whose value matches our target hostID.
			if prevProtCode == ma.P_P2P {
				if len(prevVal) > 0 { // Value for P_P2P should be the peer ID bytes
					relayCandidateID, err := peer.IDFromBytes(prevVal)
					if err == nil && relayCandidateID == hostID {
						isRelayed = true
						return false // Stop ForEach: Found our relay
					}
				}
			}
			// If this is a P_CIRCUIT component but not relayed via our specific hostID (based on the
			// immediately preceding P_P2P component), then for a standard v2 circuit address,
			// this address is not the one we're looking for. We can stop.
			return false // Stop ForEach: This P_CIRCUIT segment isn't ours or is malformed before it.
		}

		// Store current component's details to be the "previous" for the next iteration.
		prevProtCode = curProtCode
		// RawValue is appropriate for P_P2P to get the peer ID bytes.
		// For other protocols, it's their specific value (e.g., IP address bytes, port bytes).
		prevVal = c.RawValue()
		return true // Continue ForEach
	})

	return isRelayed
}

// getCustomRelayResources returns a custom configuration for the relay service with increased limits.
func getCustomRelayResources() relayservice.Resources {
	// Start with the default resources to ensure we have a good base.
	res := relayservice.DefaultResources()

	// By setting Limit to nil, we disable the per-connection Duration and Data limits.
	// This avoids a subtle bug where SetDeadline causes immediate connection failures,
	// mimicking the behavior of WithInfiniteLimits() which is known to work.
	res.Limit = nil

	// Now, we can safely override the other resource values.
	res.MaxReservations = 1024       // Max peers with reservations
	res.MaxCircuits = 64             // Max open relayed connections per peer
	res.BufferSize = 8192            // Buffer for each relayed connection
	res.MaxReservationsPerIP = 512   // Support many nodes behind a single NAT/IP
	res.MaxReservationsPerASN = 1024 // Support many nodes from a single cloud provider ASN

	return res
}

// RunRelayNode executes the main logic for a relay node.
func RunRelayNode(ctx context.Context, p2pHost host.Host, gossipTopic *pubsub.Topic, redisManager *redis.RedisManager, region string, extraAddrs []string) error {
	logger.Info("[RelayNode] Starting", "id", p2pHost.ID(), "region", region)

	// Configure relay service with resource limits.
	// Consider making limits configurable.
	resources := getCustomRelayResources()
	if _, err := relayservice.New(p2pHost, relayservice.WithResources(resources)); err != nil {
		// OR simply use this if you want absolutely no restrictions:
		// relayservice.WithInfiniteLimits(),
		logger.Error("[RelayNode] Failed to start circuit relay service", "error", err)
		return fmt.Errorf("starting circuit relay service: %w", err)
	} else {
		logger.Info("[RelayNode] Circuit relay V2 service enabled.")
	}

	// --- NEW: Set custom Admiral Ping Handler for Relays ---
	p2pHost.SetStreamHandler(core.AdmiralPingProtocol, func(s network.Stream) {
		defer s.Close()
		s.SetDeadline(time.Now().Add(shared.DefaultNetworkTimeout))
		reader := bufio.NewReader(s)

		// ... 1. Read PING ...
		pingLine, err := reader.ReadString('\n')
		if err != nil {
			s.Reset()
			return
		}

		// ... 2. Write PONG ...
		if _, err := s.Write([]byte(pingLine)); err != nil {
			s.Reset()
			return
		}

		// ... 3. Wait for PANG ...
		pongSentTime := time.Now()
		pangLine, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		rtt := time.Since(pongSentTime)

		// ... 4. Validate PANG ...
		trimmedPing := strings.TrimSpace(pingLine)
		pingParts := strings.Split(trimmedPing, ":")
		if len(pingParts) < 2 {
			return
		}
		nonce := pingParts[1]
		wantPangPrefix := fmt.Sprintf("%s:%s", core.MsgTypeAdmiralPang, nonce)
		if !strings.HasPrefix(strings.TrimSpace(pangLine), wantPangPrefix) {
			return // Invalid PANG
		}

		// 5. Publish latency event to Redis, but only for edges.
		remotePeerID := s.Conn().RemotePeer()

		// FIX: Explicitly verify this is NOT a backend before publishing.
		// This prevents spamming logs if a backend connects.
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer checkCancel()
		pi, err := redisManager.GetPeerByID(checkCtx, remotePeerID, shared.RoleBackend)
		if err == nil && pi != nil {
			return // It's a backend, ignore.
		}

		pubCtx, pubCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pubCancel()
		if err := redisManager.PublishLatencyEvent(pubCtx, p2pHost.ID(), remotePeerID, rtt); err != nil {
			// Use Debug level to avoid spamming logs for transient disconnects/unregistered peers
			logger.Debug("[RelayNode][PingHandler] Failed to publish latency event", "error", err)
		}
	})
	logger.Info("[RelayNode] Custom Admiral Ping service handler enabled for latency reporting.")
	// --- END NEW PING HANDLER ---

	// Start a background routine to keep the relay registered in Redis.
	// This prevents the RedisManager's eviction loop from treating this relay as dead
	// and removing its addresses from connected edges.
	go func() {
		// Register more frequently than the TTL (e.g., every 1/3 of TTL)
		ticker := time.NewTicker(shared.RelayInfoStoreTTL / 3)
		defer ticker.Stop()

		register := func() {
			var addrs []string
			// Collect host addresses
			for _, a := range p2pHost.Addrs() {
				addrs = append(addrs, a.String())
			}
			// Append extra/public addresses
			addrs = append(addrs, extraAddrs...)

			ri := shared.RelayInfo{
				ID:        p2pHost.ID(),
				Addresses: addrs,
				Region:    region,
				UpdatedAt: time.Now(),
			}

			// Use independent context for registration
			regCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if err := redisManager.RegisterRelay(regCtx, ri); err != nil {
				logger.Warn("[RelayNode] Failed to register relay keepalive", "error", err)
			}
		}

		// Initial registration
		register()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				register()
			}
		}
	}()

	// Notifier for Edges connecting to this Relay
	edgeNotifier := newRelayEdgeNotifier(ctx, p2pHost, redisManager, extraAddrs)
	p2pHost.Network().Notify(edgeNotifier)
	edgeNotifier.Start()
	defer p2pHost.Network().StopNotify(edgeNotifier)
	defer edgeNotifier.Close()

	// Handler for TableProtocol (serving active backends from Redis)
	p2pHost.SetStreamHandler(shared.TableProtocol, func(s network.Stream) {
		defer s.Close()

		tableCtx, tableCancel := context.WithTimeout(ctx, shared.DefaultNetworkTimeout*2) // Use parent ctx for timeout
		defer tableCancel()

		allBackendsPI, err := redisManager.GetAllPeers(tableCtx, shared.RoleBackend)
		if err != nil {
			logger.Warn("[RelayNode][TableProtocol] Error fetching backends from Redis, serving empty list", "remotePeer", s.Conn().RemotePeer(), "error", err)
			// --- FIX: On error, send an empty list instead of resetting the stream ---
			s.SetWriteDeadline(time.Now().Add(shared.DefaultNetworkTimeout))
			if errEnc := json.NewEncoder(s).Encode([]peer.AddrInfo{}); errEnc != nil {
				logger.Warn("[RelayNode][TableProtocol] Error encoding empty table after fetch error", "remotePeer", s.Conn().RemotePeer(), "error", errEnc)
				s.Reset()
			}
			// --- END FIX ---
			return
		}

		eligibleBackends := make([]peer.AddrInfo, 0)
		currentRelayID := p2pHost.ID()

		for _, pi := range allBackendsPI {
			// A relay only serves backends that are in its own region.
			if pi.Region != region {
				continue
			}
			hasPublicAddrs := pi.HasPublicAddrs() // Check if the backend has direct reachability
			isEligible := false

			if hasPublicAddrs {
				// If the backend has public addresses, only include if it's publicly reachable OR
				// if this relay is one of the relays it uses for discovery (though registry handles this)
				// For simplicity, if it has public addresses, we check if ANY address is public or via this relay.
				for _, addrStr := range pi.Addresses {
					maddr, err := ma.NewMultiaddr(addrStr)
					if err == nil && (isPublicMultiaddr(maddr) || isRelayedViaHostMultiaddr(maddr, currentRelayID)) {
						isEligible = true
						break
					}
				}
			} else {
				// If the backend has NO public addresses (relay-only), any circuit address makes it eligible
				// because another relay must have provided it a path.
				// Exception: we shouldn't announce it if it has NO addresses, but GetAllPeers handles staleness.
				for _, addrStr := range pi.Addresses {
					maddr, err := ma.NewMultiaddr(addrStr)
					if err == nil && strings.Contains(maddr.String(), "/p2p-circuit") {
						isEligible = true
						break
					}
				}
			}

			if isEligible {
				eligibleBackends = append(eligibleBackends, pi.ToAddrInfo())
			}
		}

		s.SetWriteDeadline(time.Now().Add(shared.DefaultNetworkTimeout))
		if errEnc := json.NewEncoder(s).Encode(eligibleBackends); errEnc != nil {
			logger.Warn("[RelayNode][TableProtocol] Error encoding table", "remotePeer", s.Conn().RemotePeer(), "error", errEnc)
			s.Reset()
		} else {
			logger.Info("[RelayNode][TableProtocol] Served backend table", "remotePeer", s.Conn().RemotePeer(), "count", len(eligibleBackends))
		}
	})

	// --- GOSSIP PUBLISHER ---
	// Start a goroutine to publish backend additions/removals to the gossip topic.
	if gossipTopic != nil {
		go publishBackendUpdates(ctx, p2pHost.ID(), gossipTopic, redisManager, region)
	}
	// --- END GOSSIP PUBLISHER ---

	// Optional: Relay's own subscription to the gossip topic (e.g., for metrics, inter-relay communication)
	if gossipTopic != nil {
		sub, errSub := gossipTopic.Subscribe()
		if errSub != nil {
			logger.Error("[RelayNode] Failed to subscribe to gossip topic", "error", errSub)
			// Not fatal, relay can operate without subscribing itself if only publishing
		} else {
			go func() {
				defer sub.Cancel()
				for {
					msg, errLoopSub := sub.Next(ctx)
					if errLoopSub != nil {
						// Handle gracefully based on error type (context cancelled vs other errors)
						return
					}
					if msg.ReceivedFrom == p2pHost.ID() {
						continue
					}
					// Process msg if needed by relay
				}
			}()
		}
	}

	logger.Info("[RelayNode] Setup complete. Waiting for activity or shutdown signal.")
	<-ctx.Done() // Wait for context cancellation (shutdown signal)
	logger.Info("[RelayNode] Shutting down.")
	return nil
}

// publishBackendUpdates periodically checks for backend changes in Redis and gossips them as deltas.
func publishBackendUpdates(ctx context.Context, relayID peer.ID, topic *pubsub.Topic, rm *redis.RedisManager, region string) {
	ticker := time.NewTicker(15 * time.Second) // Check for updates every 15 seconds
	defer ticker.Stop()

	// Keep track of the backends we've already announced.
	knownBackends := make(map[peer.ID]struct{})

	for {
		select {
		case <-ctx.Done():
			logger.Info("[RelayNode-Gossip] Stopping backend update publisher.")
			return
		case <-ticker.C:
			allBackends, err := rm.GetAllPeers(ctx, shared.RoleBackend)
			if err != nil {
				logger.Warn("[RelayNode-Gossip] Error fetching backends for gossip", "error", err)
				continue
			}

			currentEligible := make(map[peer.ID]shared.PeerInfo)
			// Filter for backends that are either public or relayed through THIS relay,
			// and are in the same region as THIS relay.
			for _, pi := range allBackends {
				// Relay only gossips about backends in its own region.
				if pi.Region != region {
					continue
				}

				hasPublicAddrs := pi.HasPublicAddrs() // Check if the backend has direct reachability
				isEligible := false

				if hasPublicAddrs {
					// If the backend has public addresses, consider it eligible if it has any public address
					// or if it goes through this relay.
					for _, addrStr := range pi.Addresses {
						maddr, _ := ma.NewMultiaddr(addrStr)
						if maddr != nil && (isPublicMultiaddr(maddr) || isRelayedViaHostMultiaddr(maddr, relayID)) {
							isEligible = true
							break
						}
					}
				} else {
					// If the backend has NO public addresses (relay-only mode),
					// any circuit address means it's available via *some* relay,
					// and all relays should announce it for gossip.
					for _, addrStr := range pi.Addresses {
						maddr, _ := ma.NewMultiaddr(addrStr)
						if maddr != nil && strings.Contains(maddr.String(), "/p2p-circuit") {
							isEligible = true
							break
						}
					}
				}

				if isEligible {
					currentEligible[pi.PeerID] = pi
				}
			}

			// Announce new backends
			for pid, pi := range currentEligible {
				if _, exists := knownBackends[pid]; !exists {
					delta := shared.Delta{Type: "add", Peer: pi.ToAddrInfo()}
					payload, _ := json.Marshal(delta)
					if err := topic.Publish(ctx, payload); err != nil {
						logger.Warn("[RelayNode-Gossip] Failed to publish 'add' delta", "peerID", pid, "error", err)
					} else {
						logger.Info("[RelayNode-Gossip] Published 'add' delta", "peerID", pid)
					}
					knownBackends[pid] = struct{}{}
				}
			}

			// Announce removed backends
			for pid := range knownBackends {
				if _, exists := currentEligible[pid]; !exists {
					delta := shared.Delta{Type: "remove", Peer: peer.AddrInfo{ID: pid}}
					payload, _ := json.Marshal(delta)
					if err := topic.Publish(ctx, payload); err != nil {
						logger.Warn("[RelayNode-Gossip] Failed to publish 'remove' delta", "peerID", pid, "error", err)
					} else {
						logger.Info("[RelayNode-Gossip] Published 'remove' delta", "peerID", pid)
					}
					delete(knownBackends, pid)
				}
			}
		}
	}
}

// 1) helper to build our circuit addrs for a given edge
func (ren *RelayEdgeNotifier) buildRelayCircuitAddrs(edgeID peer.ID) []ma.Multiaddr {
	uniqueAddrs := make(map[string]struct{})
	out := make([]ma.Multiaddr, 0)

	// 1. Add extraAddrs (e.g., DNS) which are assumed to be public.
	for _, haddr := range ren.extraAddrs {
		ca, err := shared.CircuitMultiaddr(haddr, ren.host.ID(), edgeID)
		if err == nil {
			if _, exists := uniqueAddrs[ca.String()]; !exists {
				uniqueAddrs[ca.String()] = struct{}{}
				out = append(out, ca)
			}
		}
	}

	// 2. Add host's discovered public addresses.
	for _, haddr := range ren.host.Addrs() {
		if _, err := haddr.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			continue // skip already‐circuit addrs
		}
		// Skip loopback and private addresses, as they are not useful for external peers.
		ip, err := manet.ToIP(haddr)
		if err == nil && (ip.IsLoopback() || ip.IsPrivate()) {
			continue
		}

		ca, err := shared.CircuitMultiaddr(haddr, ren.host.ID(), edgeID)
		if err == nil {
			if _, exists := uniqueAddrs[ca.String()]; !exists {
				uniqueAddrs[ca.String()] = struct{}{}
				out = append(out, ca)
			}
		}
	}
	return out
}

// 2) per‐edge ping + state update
func (ren *RelayEdgeNotifier) processEdge(edgeID peer.ID, relayAddrs []ma.Multiaddr) {
	ctx, cancel := context.WithTimeout(ren.ctx, shared.DefaultNetworkTimeout)
	rtt, err := core.PingPeer(ctx, ren.host, edgeID)
	cancel()

	ren.mu.Lock()
	st, exists := ren.managedEdges[edgeID]
	if exists {
		if err != nil {
			st.consecutivePingFailures++
		} else {
			st.consecutivePingFailures = 0
			st.lastSuccessfulPing = time.Now()
			// NEW: Publish the latency from this active ping
			go func(rttVal time.Duration) {
				// FIX: Swallow errors for unregistered devices to prevent log spam during race conditions
				pubCtx, pubCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer pubCancel()
				if err := ren.manager.PublishLatencyEvent(pubCtx, ren.host.ID(), edgeID, rttVal); err != nil {
					logger.Debug("[relay-edge-notifier] Failed to publish active ping latency (device likely unregistered)", "edge", edgeID, "error", err)
				}
			}(rtt)
		}
	}
	ren.mu.Unlock()

	if !exists {
		return
	}
	if err != nil {
		if st.consecutivePingFailures >= shared.MaxConsecutivePingFailuresBeforeEvict {
			ren.handleEdgeDisconnect(edgeID, relayAddrs)
		}
		return
	}
	// success → refresh in Redis
	ren.updateEdgeRegistrationInRedis(edgeID, relayAddrs)
}
