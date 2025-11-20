package edge

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/qdynamicsco/admrl-core/libp2p/relay"
	"github.com/qdynamicsco/admrl-core/libp2p/routing/edge"
	"github.com/qdynamicsco/admrl-core/shared"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/qdynamicsco/admrl-core/logger"
)

// --- Edge Node Runner ---

// RunEdgeNode sets up and starts the edge node components. It is NON-BLOCKING.
// It starts necessary background processes that will run until the provided context is canceled.
// The caller is responsible for closing the returned AdmiralEdgeRegistry.
// It now accepts an optional 'preferredBackendID' to force connection to a specific backend.
func RunEdgeNode(ctx context.Context, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, preferredBackendID string, onlineStatus <-chan bool) (*edge.AdmiralEdgeRegistry, error) {
	logger.Info("[EdgeNode] Starting", "id", p2pHost.ID())

	if len(relaysToUseStatic) == 0 {
		return nil, fmt.Errorf("RunEdgeNode requires at least one static relay to function")
	}

	// First, create and start the relay manager.
	relayCfg := relay.Config{
		Host:   p2pHost,
		Target: min(len(relaysToUseStatic), 3),
		IsEdge: true,
	}
	relayMgr, err := relay.NewManager(ctx, relayCfg, relaysToUseStatic)
	if err != nil {
		return nil, fmt.Errorf("edge failed to create relay manager: %w", err)
	}
	relayMgr.Start()

	// Launch a goroutine to stop the manager when the context is done.
	go func() {
		<-ctx.Done()
		relayMgr.Stop()
	}()

	// Now, create the edge registry, passing it the manager it will use to find relays.
	edgeReg, err := edge.NewAdmiralEdgeRegistry(ctx, p2pHost, relayMgr, preferredBackendID)
	if err != nil {
		// If registry creation fails, we should stop the manager we just started.
		relayMgr.Stop()
		return nil, fmt.Errorf("edge failed to create edge registry: %w", err)
	}

	// Synchronously process the initial online status from the channel.
	// This prevents a race condition where the caller uses the registry before its
	// online status has been set by the background goroutine.
	if onlineStatus != nil {
		select {
		case status := <-onlineStatus:
			logger.Info("[EdgeNode] Setting initial component status", "online", status)
			relayMgr.SetOnline(status)
			edgeReg.SetOnline(status)
		case <-ctx.Done():
			relayMgr.Stop() // Cleanup before returning
			return nil, ctx.Err()
		default:
			// No initial status was ready; assume offline. Background goroutine will handle changes.
			logger.Info("[EdgeNode] No initial online status available; starting offline.")
		}
	} else {
		logger.Info("[EdgeNode] No online status channel; setting components to online mode.")
		relayMgr.SetOnline(true)
		edgeReg.SetOnline(true)
	}

	edgeReg.Start() // Start the registry's background processes.

	// This goroutine handles SUBSEQUENT online/offline status transitions.
	go func() {
		if onlineStatus == nil {
			return // Already handled, nothing more to do.
		}

		for {
			select {
			case <-ctx.Done():
				return
			case newStatus, ok := <-onlineStatus:
				if !ok {
					return // channel closed
				}
				logger.Info("[EdgeNode] Relaying online status change to components", "online", newStatus)
				relayMgr.SetOnline(newStatus)
				edgeReg.SetOnline(newStatus)
			}
		}
	}()

	return edgeReg, nil
}

// MakeDecodedStreamHandler is a high-level factory that creates a libp2p stream handler.
// It decodes the incoming stream using the provided decode function and passes the
// resulting typed object to the handler function.
func MakeDecodedStreamHandler[T any](decode func([]byte) (T, error), handler func(T) error) network.StreamHandler {
	return MakeByteStreamHandler(func(b []byte) error {
		decoded, err := decode(b)
		if err != nil {
			return fmt.Errorf("failed to decode stream: %w", err)
		}
		return handler(decoded)
	})
}

// MakeByteStreamHandler is a factory that creates a libp2p stream handler.
// It abstracts away boilerplate like reading from the stream and setting deadlines,
// then passes the raw bytes to the provided handler function.
func MakeByteStreamHandler(handler func([]byte) error) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()
		s.SetDeadline(time.Now().Add(shared.DefaultNetworkTimeout * 2))
		bytes, err := io.ReadAll(s)
		if err != nil {
			logger.Error(fmt.Sprintf("Error reading stream: %v", err))
			return
		}
		if len(bytes) == 0 {
			return
		}

		if err := handler(bytes); err != nil {
			logger.Error(fmt.Sprintf("Stream handler function failed: %v", err))
		}
	}
}

// SendRequestAndGetResponse is a generic function to send a request and decode the response.
// It encapsulates the logic for opening a stream, writing data, reading the response, and decoding it.
func SendRequestAndGetResponse[T any](ctx context.Context, edgeReg *edge.AdmiralEdgeRegistry, proto protocol.ID, requestPayload []byte, decode func([]byte) (T, error)) (T, error) {
	var zero T

	stream, err := edgeReg.GetBackendStream(ctx, proto)
	if err != nil {
		return zero, fmt.Errorf("failed to get backend stream for protocol %s: %w", proto, err)
	}
	defer stream.Close()

	if _, err = stream.Write(requestPayload); err != nil {
		return zero, fmt.Errorf("failed to write to stream: %w", err)
	}

	// Close the write-side of the stream to signal to the receiver that we're done writing.
	if err := stream.CloseWrite(); err != nil {
		return zero, fmt.Errorf("failed to close write-side of stream: %w", err)
	}

	stream.SetDeadline(time.Now().Add(shared.DefaultNetworkTimeout * 2))
	bytes, err := io.ReadAll(stream)
	if err != nil {
		return zero, fmt.Errorf("error reading response stream: %w", err)
	}

	if len(bytes) == 0 {
		return zero, fmt.Errorf("received empty response")
	}

	response, err := decode(bytes)
	if err != nil {
		return zero, fmt.Errorf("error decoding response: %w", err)
	}

	return response, nil
}
