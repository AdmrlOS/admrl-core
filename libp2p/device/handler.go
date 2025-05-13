package device

import (
	"fmt"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/qdynamicsco/admrl-core/api/device"
	p2pclient "github.com/qdynamicsco/admrl-core/libp2p/client"
	"github.com/qdynamicsco/admrl-core/logger"
)

// New creates a new device command handler
func New(client *p2pclient.Client, options ...Option) (*DeviceHandler, error) {
	// Create default config
	config := &Config{
		ProtocolID: ProtocolID,
		Handlers:   NewDefaultHandlers(),
		Logger:     logger.L(),
	}

	// Apply options
	for _, opt := range options {
		opt(config)
	}

	handler := &DeviceHandler{
		client:   client,
		logger:   config.Logger,
		handlers: config.Handlers,
	}

	// Register the stream handler with the client
	client.RegisterStreamHandler(config.ProtocolID, handler.handleCommandStream)

	return handler, nil
}

// handleCommandStream processes incoming command streams
func (h *DeviceHandler) handleCommandStream(stream network.Stream) {
	remotePeerID := stream.Conn().RemotePeer().String()
	h.logger.Sugar().Infof("Received stream from %s", remotePeerID)
	defer stream.Close()

	// Read the complete command
	buf, err := io.ReadAll(stream)
	if err != nil {
		h.logger.Sugar().Errorf("Error reading from stream: %v", err)
		return
	}

	if len(buf) == 0 {
		h.logger.Sugar().Warnf("Received empty message from %s", remotePeerID)
		return
	}

	// Decode the command
	cmd, err := device.DecodeCommand(buf)
	if err != nil {
		h.logger.Sugar().Errorf("Failed to decode command: %v", err)
		h.sendErrorResponse(stream, "Failed to decode command", "")
		return
	}

	h.logger.Sugar().Infof("Received command type: %s, request ID: %s", cmd.Type, cmd.RequestID)

	// Process the command
	response := h.processCommand(cmd)

	// Encode and send the response
	respData, err := device.EncodeResponse(response)
	if err != nil {
		h.logger.Sugar().Errorf("Failed to encode response: %v", err)
		return
	}

	if _, err := stream.Write(respData); err != nil {
		h.logger.Sugar().Errorf("Error writing response: %v", err)
		return
	}

	h.logger.Sugar().Infof("Sent response for command %s, success: %v", cmd.Type, response.Success)
}

// processCommand routes commands to their appropriate handlers
func (h *DeviceHandler) processCommand(cmd *device.Command) *device.Response {
	switch cmd.Type {
	case device.CommandPing:
		if h.handlers.OnPing != nil {
			return h.handlers.OnPing(cmd)
		}
	case device.CommandRestart:
		if h.handlers.OnRestart != nil {
			return h.handlers.OnRestart(cmd)
		}
	case device.CommandShutdown:
		if h.handlers.OnShutdown != nil {
			return h.handlers.OnShutdown(cmd)
		}
	case device.CommandUpdateOS:
		if h.handlers.OnUpdateOS != nil {
			return h.handlers.OnUpdateOS(cmd)
		}
	case device.CommandGetStats:
		if h.handlers.OnGetStats != nil {
			return h.handlers.OnGetStats(cmd)
		}
	case device.CommandGetStatus:
		if h.handlers.OnGetStatus != nil {
			return h.handlers.OnGetStatus(cmd)
		}
	case device.CommandSetConfig:
		if h.handlers.OnSetConfig != nil {
			return h.handlers.OnSetConfig(cmd)
		}
	case device.CommandGetConfig:
		if h.handlers.OnGetConfig != nil {
			return h.handlers.OnGetConfig(cmd)
		}
	}

	// Use unknown command handler if defined, otherwise return a generic error
	if h.handlers.OnUnknownCommand != nil {
		return h.handlers.OnUnknownCommand(cmd)
	}

	return h.sendErrorResponse(nil, fmt.Sprintf("Unhandled command type: %s", cmd.Type), cmd.RequestID)
}

// sendErrorResponse creates and returns an error response
func (h *DeviceHandler) sendErrorResponse(stream network.Stream, errMsg string, requestID string) *device.Response {
	response := &device.Response{
		Success:   false,
		Timestamp: time.Now().UTC(),
		Error:     errMsg,
		RequestID: requestID,
	}

	// If a stream is provided, try to send the error response
	if stream != nil {
		respData, err := device.EncodeResponse(response)
		if err == nil {
			stream.Write(respData)
		}
	}

	return response
}

// SetCommandHandlers sets the handlers for different command types
func (h *DeviceHandler) SetCommandHandlers(handlers CommandHandlers) {
	h.handlers = handlers
}
