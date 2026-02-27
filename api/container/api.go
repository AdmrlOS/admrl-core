package container

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralContainerProtocol = "/admiral/container/1.0.0"

// ContainerMessage is a versatile message for the container protocol.
type ContainerMessage struct {
	// A command to be executed on a container (start, stop, etc.).
	Command *ContainerCommand `json:"command,omitempty" cbor:"command,omitempty"`

	// A status report from a container.
	Status *ContainerStatus `json:"status,omitempty" cbor:"status,omitempty"`

	// The configuration for creating or updating a container.
	Configuration *Configuration `json:"configuration,omitempty" cbor:"configuration,omitempty"`

	// The result of a command execution.
	Result *CommandResult `json:"result,omitempty" cbor:"result,omitempty"`

	// Backend -> Edge to request the current configuration object
	Request string `json:"request,omitempty" cbor:"request,omitempty"`
}

// ContainerCommand represents an action to be taken on a container.
type ContainerCommand struct {
	Action string `json:"action" cbor:"action"` // e.g., "START", "STOP", "RESTART", "GET_STATUS", "DELETE"
}

// ContainerStatus provides detailed runtime information about a container.
type ContainerStatus struct {
	State     string    `json:"state" cbor:"state"` // e.g., "RUNNING", "STOPPED", "ERROR", "CRASHING"
	StartedAt time.Time `json:"startedAt" cbor:"startedAt"`
	Error     string    `json:"error" cbor:"error"`
}

// CommandResult is a simple acknowledgement of a command.
type CommandResult struct {
	Action  string `json:"action" cbor:"action"`
	Success bool   `json:"success" cbor:"success"`
	Error   string `json:"error,omitempty" cbor:"error,omitempty"`
}

// Configuration represents the complete configuration for a container
type Configuration struct {
	Name         string                `json:"name,omitempty" cbor:"name,omitempty"`
	Command      []string              `json:"command,omitempty" cbor:"command,omitempty"`
	DesiredState string                `json:"desiredState,omitempty" cbor:"desiredState,omitempty"` // Valid values: "RUNNING" (default), "STOPPED"
	Environment  map[string]string     `json:"env,omitempty" cbor:"env,omitempty"`
	Identity     *DeviceIdentification `json:"ident,omitempty" cbor:"ident,omitempty"`
	Image        string                `json:"image,omitempty" cbor:"image,omitempty"`
	Mounts       []Mount               `json:"mounts,omitempty" cbor:"mounts,omitempty"`
	Options      *Options              `json:"options,omitempty" cbor:"options,omitempty"`
	Ports        []Port                `json:"ports,omitempty" cbor:"ports,omitempty"`
	UpdatedAt    time.Time             `json:"updatedAt,omitempty" cbor:"updatedAt,omitempty"`
	Version      int                   `json:"version,omitempty" cbor:"version,omitempty"`
	Volumes      map[string]Volume     `json:"volumes,omitempty" cbor:"volumes,omitempty"`
}

type DeviceIdentification struct {
	DeviceId string `json:"deviceId,omitempty" cbor:"deviceId,omitempty"`
	OrgId    string `json:"orgId,omitempty" cbor:"orgId,omitempty"`
	FleetId  string `json:"fleetId,omitempty" cbor:"fleetId,omitempty"`
}

type Port struct {
	Port     string `json:"port" cbor:"port"`
	Protocol string `json:"protocol" cbor:"protocol"`
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string   `json:"type,omitempty" cbor:"type,omitempty"`
	Source      string   `json:"source,omitempty" cbor:"source,omitempty"`
	Destination string   `json:"destination,omitempty" cbor:"destination,omitempty"`
	Options     []string `json:"options,omitempty" cbor:"options,omitempty"`
}

// Options defines container runtime options
type Options struct {
	// If true, the workloads manages the screen/inputs.
	// If false, the Admiral Status UI remains the active TTY owner.
	Interactive    *bool    `json:"interactive,omitempty" cbor:"interactive,omitempty"`
	HostNamespaces []string `json:"namespaces,omitempty" cbor:"namespaces,omitempty"`
	HostResolvconf bool     `json:"useHostResolv,omitempty" cbor:"useHostResolv,omitempty"`
	HostHostsFile  bool     `json:"useHostHosts,omitempty" cbor:"useHostHosts,omitempty"`
	IsolateDevices bool     `json:"isolateDevices,omitempty" cbor:"isolateDevices,omitempty"`
	ReadOnlyRoot   bool     `json:"readOnlyRoot,omitempty" cbor:"readOnlyRoot,omitempty"`
	EphemeralRoot  bool     `json:"ephemeralRoot,omitempty" cbor:"ephemeralRoot,omitempty"`
	RetentionLimit int      `json:"retentionLimit,omitempty" cbor:"retentionLimit,omitempty"`
}

type Volume struct {
	Source      string   `json:"source,omitempty" cbor:"source,omitempty"`
	Destination string   `json:"destination,omitempty" cbor:"destination,omitempty"`
	Options     []string `json:"options,omitempty" cbor:"options,omitempty"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(ContainerMessage{})
	gob.Register(ContainerCommand{})
	gob.Register(ContainerStatus{})
	gob.Register(CommandResult{})
	gob.Register(Configuration{})
	gob.Register(Mount{})
	gob.Register(Options{})
	gob.Register(Volume{})
	gob.Register(Port{})
	gob.Register(map[string]string{})
	gob.Register(map[string]Volume{})
	gob.Register([]string{})
	gob.Register([]Mount{})
	gob.Register([]Port{})
}

// Encode serializes the ContainerMessage using gob encoding
func (m *ContainerMessage) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeContainerMessage deserializes a ContainerMessage from gob encoding
func DecodeContainerMessage(data []byte) (*ContainerMessage, error) {
	var msg ContainerMessage
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}
