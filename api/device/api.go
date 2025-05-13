package device

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// CommandType defines the type of command to be executed on a device
type CommandType string

const (
	// System commands
	CommandPing     CommandType = "ping"
	CommandRestart  CommandType = "restart"
	CommandShutdown CommandType = "shutdown"
	CommandUpdateOS CommandType = "update_os"

	// Information commands
	CommandGetStats  CommandType = "get_stats"
	CommandGetStatus CommandType = "get_status"

	// Configuration commands
	CommandSetConfig CommandType = "set_config"
	CommandGetConfig CommandType = "get_config"
)

// Command represents a structured command to be sent to a device
type Command struct {
	Type      CommandType    `gob:"type"`
	Timestamp time.Time      `gob:"timestamp"`
	Payload   map[string]any `gob:"payload,omitempty"`
	RequestID string         `gob:"requestID"`
}

// Response represents a structured response from a device
type Response struct {
	Success   bool           `gob:"success"`
	Timestamp time.Time      `gob:"timestamp"`
	Data      map[string]any `gob:"data,omitempty"`
	Error     string         `gob:"error,omitempty"`
	RequestID string         `gob:"requestID"`
}

// SystemStats represents the system statistics from a device
type SystemStats struct {
	Uptime         time.Duration `gob:"uptime"`
	CPUUsage       float64       `gob:"cpuUsage"`
	MemoryUsage    float64       `gob:"memoryUsage"`
	DiskUsage      float64       `gob:"diskUsage"`
	NetworkRxBytes int64         `gob:"networkRxBytes"`
	NetworkTxBytes int64         `gob:"networkTxBytes"`
	Temperature    float64       `gob:"temperatureCelsius"`
	LastReboot     time.Time     `gob:"lastReboot"`
	OSVersion      string        `gob:"osVersion"`
}

// OSUpdateConfig represents OS update configuration
type OSUpdateConfig struct {
	DockerImageURL string `gob:"dockerImageURL"`
	Version        string `gob:"version"`
	ForceUpdate    bool   `gob:"forceUpdate,omitempty"`
}

// DeviceStatus represents the current status of a device
type DeviceStatus struct {
	Online          bool      `gob:"online"`
	CurrentImageURL string    `gob:"currentImageURL"`
	CurrentVersion  string    `gob:"currentVersion"`
	LastSeen        time.Time `gob:"lastSeen"`
	Mode            string    `gob:"mode"`
	NetworkStatus   string    `gob:"networkStatus"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(Command{})
	gob.Register(Response{})
	gob.Register(SystemStats{})
	gob.Register(OSUpdateConfig{})
	gob.Register(DeviceStatus{})
	gob.Register(map[string]any{})
	gob.Register(map[string]string{})
	gob.Register([]string{})
}

// NewCommand creates a new command with the specified type and payload
func NewCommand(cmdType CommandType, payload map[string]any) *Command {
	return &Command{
		Type:      cmdType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
		RequestID: generateRequestID(),
	}
}

// NewCommandWithRequestID creates a new command with a specific request ID
func NewCommandWithRequestID(cmdType CommandType, payload map[string]any, requestID string) *Command {
	return &Command{
		Type:      cmdType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
		RequestID: requestID,
	}
}

// NewPingCommand creates a new ping command
func NewPingCommand() *Command {
	return NewCommand(CommandPing, nil)
}

// NewRestartCommand creates a command to restart the device
func NewRestartCommand(force bool) *Command {
	return NewCommand(CommandRestart, map[string]any{
		"force": force,
	})
}

// NewShutdownCommand creates a command to shutdown the device
func NewShutdownCommand(force bool) *Command {
	return NewCommand(CommandShutdown, map[string]any{
		"force": force,
	})
}

// NewUpdateOSCommand creates a command to update the device OS
func NewUpdateOSCommand(imageURL, version string, force bool) *Command {
	return NewCommand(CommandUpdateOS, map[string]any{
		"docker_image_url": imageURL,
		"version":          version,
		"force_update":     force,
	})
}

// NewGetStatsCommand creates a command to retrieve system stats
func NewGetStatsCommand() *Command {
	return NewCommand(CommandGetStats, nil)
}

// NewGetStatusCommand creates a command to retrieve device status
func NewGetStatusCommand() *Command {
	return NewCommand(CommandGetStatus, nil)
}

// NewSetConfigCommand creates a command to update device configuration
func NewSetConfigCommand(configs map[string]any) *Command {
	return NewCommand(CommandSetConfig, configs)
}

// NewGetConfigCommand creates a command to retrieve device configuration
func NewGetConfigCommand(keys []string) *Command {
	return NewCommand(CommandGetConfig, map[string]any{
		"keys": keys,
	})
}

// EncodeCommand serializes the command using gob encoding
func EncodeCommand(cmd *Command) ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(cmd); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeCommand deserializes a command from gob encoding
func DecodeCommand(data []byte) (*Command, error) {
	var cmd Command
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&cmd); err != nil {
		return nil, err
	}
	return &cmd, nil
}

// EncodeResponse serializes the response using gob encoding
func EncodeResponse(resp *Response) ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(resp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeResponse deserializes a response from gob encoding
func DecodeResponse(data []byte) (*Response, error) {
	var resp Response
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// generateRequestID creates a unique UUID-based request ID
func generateRequestID() string {
	return uuid.New().String()
}

// GenerateIdempotencyRequestID creates a deterministic request ID based on parameters
func GenerateIdempotencyRequestID(targetPeerID string, cmdType CommandType, idempotencyKey string) string {
	h := sha256.New()
	h.Write([]byte(targetPeerID))
	h.Write([]byte(string(cmdType)))
	h.Write([]byte(idempotencyKey))

	return fmt.Sprintf("%x", h.Sum(nil))
}
