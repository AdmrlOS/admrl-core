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

	// Track last registered addresses to detect changes
	mu              sync.Mutex
	lastRegistered  []string
	lastRegisterErr error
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
	uniqueAddrStrings := make(map[string]struct{})
	hostID := nsr.host.ID()

	// 1. Add extra addresses first
	for _, addrStr := range nsr.extraAddrs {
		finalAddr := addrStr
		if !strings.Contains(addrStr, "/p2p/") {
			finalAddr = fmt.Sprintf("%s/p2p/%s", addrStr, hostID)
		}
		uniqueAddrStrings[finalAddr] = struct{}{}
	}

	// 2. Add direct addresses
	for _, maddr := range nsr.host.Addrs() {
		if strings.Contains(maddr.String(), "/p2p-circuit") {
			continue
		}
		ip, err := manet.ToIP(maddr)
		if err == nil && ip.IsLoopback() {
			continue
		}
		fullAddr := fmt.Sprintf("%s/p2p/%s", maddr.String(), hostID)
		uniqueAddrStrings[fullAddr] = struct{}{}
	}

	// 3. Add circuit addresses
	circuitDestID := hostID
	if nsr.relayMgr != nil && nsr.role == shared.RoleBackend && nsr.p2pHostID != "" {
		circuitDestID = nsr.p2pHostID
	}

	if nsr.relayMgr != nil {
		// FIX: Use IsRecovering() to decide whether to trust the active relay list.
		// If recovering, we skip adding circuit addresses but WE PROCEED to register
		// direct addresses to ensure our heartbeat timestamp is updated in Redis.
		if !nsr.relayMgr.IsRecovering() {
			activeRelays := nsr.relayMgr.GetActive()
			if len(activeRelays) > 0 {
				logger.Debug("[NodeSelfRegistrar] Constructing circuit addresses", "activeRelayCount", len(activeRelays), "targetCircuitPeerID", circuitDestID)

				for _, rInfo := range activeRelays {
					if len(rInfo.Addrs) == 0 {
						continue
					}

					var relayMAddr ma.Multiaddr
					for _, addr := range rInfo.Addrs {
						if strings.Contains(addr.String(), "/dns") {
							relayMAddr = addr
							break
						}
					}

					if relayMAddr == nil {
						for _, addr := range rInfo.Addrs {
							ip, err := manet.ToIP(addr)
							if err == nil && !ip.IsLoopback() && !ip.IsPrivate() {
								relayMAddr = addr
								break
							}
						}
					}

					if relayMAddr == nil {
						relayMAddr = rInfo.Addrs[0]
					}

					circuitMa, err := shared.CircuitMultiaddr(relayMAddr, rInfo.ID, circuitDestID)
					if err != nil {
						decapsulated, decapErr := ma.NewMultiaddr(strings.Split(relayMAddr.String(), "/p2p/")[0])
						if decapErr == nil {
							circuitMa, err = shared.CircuitMultiaddr(decapsulated, rInfo.ID, circuitDestID)
						}
						if err != nil {
							logger.Warn("[NodeSelfRegistrar] Failed to create circuit multiaddr", "error", err)
							continue
						}
					}
					uniqueAddrStrings[circuitMa.String()] = struct{}{}
				}
			}
		} else {
			logger.Debug("[NodeSelfRegistrar] RelayManager is recovering; skipping circuit addresses for this update.")
		}
	}

	// 4. Collect and sort
	finalAddrStrings := make([]string, 0, len(uniqueAddrStrings))
	for strAddr := range uniqueAddrStrings {
		finalAddrStrings = append(finalAddrStrings, strAddr)
	}
	sort.Strings(finalAddrStrings)

	// Check if addresses changed
	nsr.mu.Lock()
	addressesChanged := !stringSlicesEqual(nsr.lastRegistered, finalAddrStrings)
	nsr.mu.Unlock()

	if addressesChanged {
		logger.Info("[NodeSelfRegistrar] Address set changed, updating registration",
			"peerID", nsr.id, "newCount", len(finalAddrStrings))
	}

	regCtx, cancel := context.WithTimeout(nsr.ctx, 10*time.Second)
	defer cancel()

	err := nsr.registerFn(regCtx, finalAddrStrings)

	nsr.mu.Lock()
	if err == nil {
		nsr.lastRegistered = finalAddrStrings
		nsr.lastRegisterErr = nil
	} else {
		nsr.lastRegisterErr = err
	}
	nsr.mu.Unlock()

	if nsr.ctx.Err() == nil {
		if err != nil {
			logger.Error("Failed to register/refresh node", "peerID", nsr.id, "role", nsr.role, "error", err)
		} else if addressesChanged {
			logger.Info("Successfully registered/refreshed node", "peerID", nsr.id, "role", nsr.role, "addrsCount", len(finalAddrStrings))
		}
	}
	return err
}

func (nsr *NodeSelfRegistrar) refreshLoop() {
	defer nsr.wg.Done()
	ticker := time.NewTicker(nsr.refreshRate)
	defer ticker.Stop()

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
			// NO DEBOUNCE - register immediately on relay changes
			// This is critical for fast recovery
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
		logger.Warn("Failed to deregister node on shutdown", "peerID", nsr.id, "role", nsr.role, "error", err)
	} else {
		logger.Info("Successfully deregistered node on shutdown", "peerID", nsr.id, "role", nsr.role)
	}
	logger.Info("NodeSelfRegistrar closed", "peerID", nsr.id, "role", nsr.role)
}

// Reset forces the next registration attempt to proceed regardless of whether addresses have changed.
// Useful when coming back online after a long outage where the Redis key might have expired.
func (nsr *NodeSelfRegistrar) Reset() {
	nsr.mu.Lock()
	defer nsr.mu.Unlock()
	nsr.lastRegistered = nil
	logger.Info("[NodeSelfRegistrar] Usage state reset; next registration will be forced.")
}

// stringSlicesEqual compares two string slices for equality
func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
