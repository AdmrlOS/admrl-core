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
	Command *ContainerCommand `json:"command,omitempty" cbor:"1,keyasint,omitempty,omitzero"`

	// A status report from a container.
	Status *ContainerStatus `json:"status,omitempty" cbor:"2,keyasint,omitempty,omitzero"`

	// The configuration for creating or updating a container.
	Configuration *Configuration `json:"configuration,omitempty" cbor:"3,keyasint,omitempty,omitzero"`

	// The result of a command execution.
	Result *CommandResult `json:"result,omitempty" cbor:"4,keyasint,omitempty,omitzero"`

	// Backend -> Edge to request the current configuration object
	Request string `json:"request,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// ContainerCommand represents an action to be taken on a container.
type ContainerCommand struct {
	Action string `json:"action" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "START", "STOP", "RESTART", "GET_STATUS", "DELETE"
}

// ContainerStatus provides detailed runtime information about a container.
type ContainerStatus struct {
	State     string    `json:"state" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "RUNNING", "STOPPED", "ERROR", "CRASHING"
	StartedAt time.Time `json:"startedAt" cbor:"2,keyasint,omitempty,omitzero"`
	Error     string    `json:"error" cbor:"3,keyasint,omitempty,omitzero"`
}

// CommandResult is a simple acknowledgement of a command.
type CommandResult struct {
	Action  string `json:"action" cbor:"1,keyasint,omitempty,omitzero"`
	Success bool   `json:"success" cbor:"2,keyasint,omitempty,omitzero"`
	Error   string `json:"error,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// Configuration represents the complete configuration for a container
type Configuration struct {
	Name         string                `json:"name,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Command      []string              `json:"command,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	DesiredState string                `json:"desiredState,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // Valid values: "RUNNING" (default), "STOPPED"
	Environment  map[string]string     `json:"env,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Identity     *DeviceIdentification `json:"ident,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	Image        string                `json:"image,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	Mounts       []Mount               `json:"mounts,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	Options      *Options              `json:"options,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	Ports        []Port                `json:"ports,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	UpdatedAt    time.Time             `json:"updatedAt,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
	Version      int                   `json:"version,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
	Volumes      map[string]Volume     `json:"volumes,omitempty" cbor:"12,keyasint,omitempty,omitzero"`
}

type DeviceIdentification struct {
	DeviceId string `json:"deviceId,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	OrgId    string `json:"orgId,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	FleetId  string `json:"fleetId,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

type Port struct {
	Port     string `json:"port" cbor:"1,keyasint,omitempty,omitzero"`
	Protocol string `json:"protocol" cbor:"2,keyasint,omitempty,omitzero"`
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string   `json:"type,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Source      string   `json:"source,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Destination string   `json:"destination,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Options     []string `json:"options,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// Options defines container runtime options
type Options struct {
	// If true, the workloads manages the screen/inputs.
	// If false, the Admiral Status UI remains the active TTY owner.
	Interactive    *bool    `json:"interactive,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	HostNamespaces []string `json:"namespaces,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	HostResolvconf bool     `json:"useHostResolv,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	HostHostsFile  bool     `json:"useHostHosts,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	IsolateDevices bool     `json:"isolateDevices,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	ReadOnlyRoot   bool     `json:"readOnlyRoot,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	EphemeralRoot  bool     `json:"ephemeralRoot,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	RetentionLimit int      `json:"retentionLimit,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
}

type Volume struct {
	Source      string   `json:"source,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Destination string   `json:"destination,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Options     []string `json:"options,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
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
