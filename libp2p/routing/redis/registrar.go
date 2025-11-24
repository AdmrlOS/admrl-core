package redis

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-core/libp2p/relay"
	"github.com/qdynamicsco/admrl-core/shared"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/qdynamicsco/admrl-core/logger"
)

// NodeSelfRegistrar manages the periodic (re-)registration of a node's info.
type NodeSelfRegistrar struct {
	manager      *RedisManager
	host         host.Host
	role         shared.Role
	region       string
	id           peer.ID
	p2pHostID    peer.ID
	relayMgr     *relay.Manager
	extraAddrs   []string
	registerFn   func(ctx context.Context, addrs []string) error
	deregisterFn func(ctx context.Context) error
	refreshRate  time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewNodeSelfRegistrar creates, immediately registers, and starts refreshing a node.
func NewNodeSelfRegistrar(
	appCtx context.Context,
	h host.Host,
	manager *RedisManager,
	role shared.Role,
	refreshRate time.Duration,
	extraAddrs []string,
	relayMgr *relay.Manager,
	p2pNodeID peer.ID,
	region string,
) (*NodeSelfRegistrar, error) {
	if manager == nil {
		return nil, fmt.Errorf("RedisManager cannot be nil")
	}
	if h == nil {
		return nil, fmt.Errorf("host cannot be nil")
	}
	if role != shared.RoleBackend && role != shared.RoleRelay {
		return nil, fmt.Errorf(
			"unsupported role for self-registration: %s. Supported: %s, %s",
			role, shared.RoleBackend, shared.RoleRelay,
		)
	}
	if refreshRate <= 0 {
		refreshRate = shared.DefaultRefreshInterval
	}

	ctx, cancel := context.WithCancel(appCtx)
	nsr := &NodeSelfRegistrar{
		manager:     manager,
		host:        h,
		role:        role,
		region:      region,
		p2pHostID:   p2pNodeID,
		relayMgr:    relayMgr,
		extraAddrs:  extraAddrs,
		refreshRate: refreshRate,
		ctx:         ctx,
		cancel:      cancel,
	}

	switch role {
	case shared.RoleBackend:
		pi := shared.NewPeerInfo(h.ID(), role, nsr.region, nil)
		nsr.id = pi.PeerID
		nsr.registerFn = func(ctx context.Context, addrs []string) error {
			pi.Addresses = addrs
			pi.Region = nsr.region
			return manager.RegisterPeer(ctx, pi)
		}
		nsr.deregisterFn = func(ctx context.Context) error {
			return manager.DeregisterPeerInfo(ctx, pi.Role, pi.PeerID)
		}

	case shared.RoleRelay:
		ri := shared.NewRelayInfo(h.ID(), nsr.region, nil)
		nsr.id = ri.ID
		nsr.registerFn = func(ctx context.Context, addrs []string) error {
			ri.Addresses = addrs
			ri.Region = nsr.region
			return manager.RegisterRelay(ctx, ri)
		}
		nsr.deregisterFn = func(ctx context.Context) error {
			return manager.DeregisterRelayInfo(ctx, ri.ID)
		}
	}

	if err := nsr.RegisterCurrentNode(); err != nil {
		cancel()
		return nil, fmt.Errorf("initial node registration failed: %w", err)
	}

	nsr.wg.Add(1)
	go nsr.refreshLoop()
	logger.Info("NodeSelfRegistrar started", "peerID", nsr.id, "role", role)
	return nsr, nil
}

func (nsr *NodeSelfRegistrar) RegisterCurrentNode() error {
	// Use a map for deduplication to ensure no duplicate addresses are registered.
	uniqueAddrStrings := make(map[string]struct{})
	hostID := nsr.host.ID()

	// 1. Add extra addresses first (e.g., from DNS).
	// This ensures they are included and gives them preference during registration.
	for _, addrStr := range nsr.extraAddrs {
		// Ensure the extra address has a peer ID component. If not, add this host's.
		finalAddr := addrStr
		if !strings.Contains(addrStr, "/p2p/") {
			finalAddr = fmt.Sprintf("%s/p2p/%s", addrStr, hostID)
		}
		uniqueAddrStrings[finalAddr] = struct{}{}
	}

	// 2. Add direct (non-circuit) addresses from the host's actual listen addresses.
	for _, maddr := range nsr.host.Addrs() {
		// Skip circuit addresses and non-public (loopback, private) addresses.
		if strings.Contains(maddr.String(), "/p2p-circuit") {
			continue
		}
		ip, err := manet.ToIP(maddr)
		if err == nil {
			// Do not register loopback addresses, but allow private IPs as they are
			// common and necessary in containerized or VPC environments.
			if ip.IsLoopback() {
				continue
			}
		}

		// Append the host's peer ID to create a full, dialable multiaddress.
		fullAddr := fmt.Sprintf("%s/p2p/%s", maddr.String(), hostID)
		uniqueAddrStrings[fullAddr] = struct{}{}
	}

	// 3. Add circuit addresses based on currently active relays.
	circuitDestID := hostID // Default to the primary host ID being registered.
	// For Backend, use the p2pHostID if provided and different from the registration host ID.
	if nsr.relayMgr != nil && nsr.role == shared.RoleBackend && nsr.p2pHostID != "" {
		circuitDestID = nsr.p2pHostID
	}

	if nsr.relayMgr != nil { // This applies to Backend and Edge roles with relay managers
		activeRelays := nsr.relayMgr.GetActive() // This is the source for current active relays
		if len(activeRelays) > 0 {
			logger.Info("[NodeSelfRegistrar] Constructing circuit addresses", "activeRelayCount", len(activeRelays), "targetCircuitPeerID", circuitDestID)

			for _, rInfo := range activeRelays {
				if len(rInfo.Addrs) == 0 {
					logger.Warn("[NodeSelfRegistrar] Relay has no addresses to form circuit", "relayID", rInfo.ID)
					continue
				}

				// Find the best address for the relay: prefer DNS, then public IPs.
				var relayMAddr ma.Multiaddr
				for _, addr := range rInfo.Addrs {
					if strings.Contains(addr.String(), "/dns") {
						relayMAddr = addr
						break // Found a DNS address, this is preferred.
					}
				}

				if relayMAddr == nil {
					// No DNS address found, look for a public IP.
					for _, addr := range rInfo.Addrs {
						ip, err := manet.ToIP(addr)
						// Check if it's a non-private, non-loopback IP.
						if err == nil && !ip.IsLoopback() && !ip.IsPrivate() {
							relayMAddr = addr
							break // Found a public IP, use this.
						}
					}
				}

				// Fallback to the first address if no suitable public address was found.
				if relayMAddr == nil {
					relayMAddr = rInfo.Addrs[0]
				}

				// Construct circuit address: /<relayMAddr>/p2p/<relayID>/p2p-circuit/p2p/<circuitDestID>
				circuitMa, err := shared.CircuitMultiaddr(relayMAddr, rInfo.ID, circuitDestID)
				if err != nil {
					// Try to strip the /p2p/<ID> component from relayMAddr and retry.
					// Sometimes relayMAddr encapsulates the peer ID which CircuitMultiaddr might add again.
					decapsulated, decapErr := ma.NewMultiaddr(strings.Split(relayMAddr.String(), "/p2p/")[0])
					if decapErr == nil {
						circuitMa, err = shared.CircuitMultiaddr(decapsulated, rInfo.ID, circuitDestID)
					}

					if err != nil {
						logger.Warn("[NodeSelfRegistrar] Failed to create circuit multiaddr",
							"relayMAddr", relayMAddr, "relayID", rInfo.ID, "destPeerID", circuitDestID, "error", err)
						continue
					}
				}
				uniqueAddrStrings[circuitMa.String()] = struct{}{}
			}
		}
	}

	// 4. Collect, sort, and register the final list of addresses.
	finalAddrStrings := make([]string, 0, len(uniqueAddrStrings))
	for strAddr := range uniqueAddrStrings {
		finalAddrStrings = append(finalAddrStrings, strAddr)
	}
	sort.Strings(finalAddrStrings) // Sort for consistent registration order

	regCtx, cancel := context.WithTimeout(nsr.ctx, 10*time.Second)
	defer cancel()

	err := nsr.registerFn(regCtx, finalAddrStrings)

	fields := []any{"peerID", nsr.id, "role", nsr.role, "addrsCount", len(finalAddrStrings)}
	if nsr.ctx.Err() == nil {
		if err != nil {
			logger.Error("Failed to register/refresh node", append(fields, "error", err, "addrs", finalAddrStrings)...)
		} else {
			logger.Info("Successfully registered/refreshed node", fields...)
		}
	}
	return err
}

func (nsr *NodeSelfRegistrar) refreshLoop() {
	defer nsr.wg.Done()
	ticker := time.NewTicker(nsr.refreshRate)
	defer ticker.Stop()

	// If available, listen to relay manager updates to trigger immediate re-registration.
	var activeUpdates <-chan struct{}
	if nsr.relayMgr != nil {
		activeUpdates = nsr.relayMgr.ActivesModified()
	}

	for {
		select {
		case <-nsr.ctx.Done():
			logger.Info("NodeSelfRegistrar refresh loop stopping", "peerID", nsr.id, "role", nsr.role)
			return
		case <-ticker.C:
			if err := nsr.RegisterCurrentNode(); err != nil {
				// Log handled inside RegisterCurrentNode
			}
		case <-activeUpdates:
			// Debounce slightly to allow for multiple rapid updates (e.g. mass disconnect)
			select {
			case <-time.After(500 * time.Millisecond):
			case <-nsr.ctx.Done():
				return
			}
			logger.Info("NodeSelfRegistrar triggered by relay update", "peerID", nsr.id)
			if err := nsr.RegisterCurrentNode(); err != nil {
				// Log handled inside RegisterCurrentNode
			}
		}
	}
}

// Close stops the registrar, waits for shutdown, and deregisters the node.
func (nsr *NodeSelfRegistrar) Close() {
	logger.Info("Closing NodeSelfRegistrar", "peerID", nsr.id, "role", nsr.role)
	nsr.cancel()
	nsr.wg.Wait()

	deregCtx, cancelDereg := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelDereg()

	if err := nsr.deregisterFn(deregCtx); err != nil {
		logger.Warn("Failed to deregister node on shutdown",
			"peerID", nsr.id, "role", nsr.role, "error", err,
		)
	} else {
		logger.Info("Successfully deregistered node on shutdown", "peerID", nsr.id, "role", nsr.role)
	}
	logger.Info("NodeSelfRegistrar closed", "peerID", nsr.id, "role", nsr.role)
}
