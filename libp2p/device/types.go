package device

import (
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/qdynamicsco/admrl-core/api/device"
	p2pclient "github.com/qdynamicsco/admrl-core/libp2p/client"
	"go.uber.org/zap"
)

// ProtocolID is the default protocol ID for the device control protocol
const ProtocolID = protocol.ID("/admrl/device/1.0.0")

// DeviceHandler handles device-specific commands
type DeviceHandler struct {
	client   *p2pclient.Client
	logger   *zap.Logger
	handlers CommandHandlers
}

// CommandHandlers contains handler functions for different command types
type CommandHandlers struct {
	// System commands
	OnPing     func(cmd *device.Command) *device.Response
	OnRestart  func(cmd *device.Command) *device.Response
	OnShutdown func(cmd *device.Command) *device.Response
	OnUpdateOS func(cmd *device.Command) *device.Response

	// Information commands
	OnGetStats  func(cmd *device.Command) *device.Response
	OnGetStatus func(cmd *device.Command) *device.Response

	// Configuration commands
	OnSetConfig func(cmd *device.Command) *device.Response
	OnGetConfig func(cmd *device.Command) *device.Response

	// Default handler for unknown commands
	OnUnknownCommand func(cmd *device.Command) *device.Response
}

// Config contains configuration options for the device handler
type Config struct {
	// The protocol ID to handle
	ProtocolID protocol.ID

	// Custom command handlers
	Handlers CommandHandlers

	// Logger for the handler
	Logger *zap.Logger
}

// Option is a function that configures a DeviceHandler
type Option func(*Config)
