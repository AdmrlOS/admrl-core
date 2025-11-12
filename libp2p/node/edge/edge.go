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
func RunEdgeNode(ctx context.Context, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, preferredBackendID string) (*edge.AdmiralEdgeRegistry, error) {
	logger.Info("[EdgeNode] Starting", "id", p2pHost.ID())
	if len(relaysToUseStatic) == 0 {
		logger.Warn("[EdgeNode] No static relays configured. Backend discovery might be limited.")
	}

	var relayMgr *relay.Manager
	var err error
	if len(relaysToUseStatic) > 0 {
		cfg := relay.Config{
			Host: p2pHost, Target: min(len(relaysToUseStatic), 3), // e.g. Target 3 best relays
			IsEdge: true,
		}
		relayMgr, err = relay.NewManager(ctx, cfg, relaysToUseStatic)
		if err != nil {
			return nil, fmt.Errorf("edge failed to create relay manager: %w", err)
		}
		relayMgr.Start()
		// Wait for the context to be done, then stop the manager
		go func() {
			<-ctx.Done()
			relayMgr.Stop()
		}()
	}

	// AdmiralEdgeRegistry for discovering backends. The caller is responsible for closing it.
	// Pass the preferredBackendID here from the function argument.
	edgeReg, err := edge.NewAdmiralEdgeRegistry(ctx, p2pHost, relaysToUseStatic, preferredBackendID)
	if err != nil {
		return nil, fmt.Errorf("edge failed to create edge registry: %w", err)
	}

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
