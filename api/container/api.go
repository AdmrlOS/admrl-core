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
	Command *ContainerCommand `json:"command,omitempty"`

	// A status report from a container.
	Status *ContainerStatus `json:"status,omitempty"`

	// The configuration for creating or updating a container.
	Configuration *Configuration `json:"configuration,omitempty"`

	// The result of a command execution.
	Result *CommandResult `json:"result,omitempty"`

	// Backend -> Edge to request the current configuration object
	Request string `json:"request,omitempty"`
}

// ContainerCommand represents an action to be taken on a container.
type ContainerCommand struct {
	Action string `json:"action"` // e.g., "START", "STOP", "RESTART", "GET_STATUS", "DELETE"
}

// ContainerStatus provides detailed runtime information about a container.
type ContainerStatus struct {
	State     string    `json:"state"` // e.g., "RUNNING", "STOPPED", "ERROR", "CRASHING"
	StartedAt time.Time `json:"startedAt"`
	Error     string    `json:"error"`
}

// CommandResult is a simple acknowledgement of a command.
type CommandResult struct {
	Action  string `json:"action"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// Configuration represents the complete configuration for a container
type Configuration struct {
	Command      []string              `json:"command,omitempty"`
	DesiredState string                `json:"desiredState,omitempty"` // Valid values: "RUNNING" (default), "STOPPED"
	Environment  map[string]string     `json:"env,omitempty"`
	Identity     *DeviceIdentification `json:"ident,omitempty"`
	Image        string                `json:"image,omitempty"`
	Mounts       []Mount               `json:"mounts,omitempty"`
	Options      *Options              `json:"options,omitempty"`
	Ports        []Port                `json:"ports,omitempty"`
	UpdatedAt    time.Time             `json:"updatedAt,omitempty"`
	Version      int                   `json:"version,omitempty"`
	Volumes      map[string]Volume     `json:"volumes,omitempty"`
}

type DeviceIdentification struct {
	DeviceId string
	OrgId    string
	FleetId  string
}

type Port struct {
	Port     string
	Protocol string
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string   `json:"type,omitempty"`
	Source      string   `json:"source,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// Options defines container runtime options
type Options struct {
	// If true, the workloads manages the screen/inputs.
	// If false, the Admiral Status UI remains the active TTY owner.
	Interactive    *bool    `json:"interactive,omitempty"`
	HostNamespaces []string `json:"namespaces,omitempty"`
	HostResolvconf bool     `json:"useHostResolv,omitempty"`
	HostHostsFile  bool     `json:"useHostHosts,omitempty"`
	IsolateDevices bool     `json:"isolateDevices,omitempty"`
	ReadOnlyRoot   bool     `json:"readOnlyRoot,omitempty"`
	EphemeralRoot  bool     `json:"ephemeralRoot,omitempty"`
}

type Volume struct {
	Source      string   `json:"source,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Options     []string `json:"options,omitempty"`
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
