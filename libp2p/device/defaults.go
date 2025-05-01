package device

import (
	"time"

	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/qdynamicsco/admrl-core/api/device"
	"go.uber.org/zap"
)

// NewDefaultHandlers creates a set of default command handlers that return appropriate error responses
func NewDefaultHandlers() CommandHandlers {
	return CommandHandlers{
		OnPing: func(cmd *device.Command) *device.Response {
			return &device.Response{
				Success:   true,
				Timestamp: time.Now().UTC(),
				RequestID: cmd.RequestID,
				Data: map[string]any{
					"message": "pong",
				},
			}
		},
		OnUnknownCommand: func(cmd *device.Command) *device.Response {
			return &device.Response{
				Success:   false,
				Timestamp: time.Now().UTC(),
				RequestID: cmd.RequestID,
				Error:     "Command not implemented",
			}
		},
	}
}

// WithProtocolID sets a custom protocol ID
func WithProtocolID(protocolID protocol.ID) Option {
	return func(c *Config) {
		c.ProtocolID = protocolID
	}
}

// WithLogger sets a custom logger
func WithLogger(logger *zap.Logger) Option {
	return func(c *Config) {
		c.Logger = logger
	}
}

// WithHandlers sets custom command handlers
func WithHandlers(handlers CommandHandlers) Option {
	return func(c *Config) {
		c.Handlers = handlers
	}
}
