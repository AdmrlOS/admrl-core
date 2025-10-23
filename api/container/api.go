package container

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralContainerProtocol = "/admiral/container/1.0.0"

// Configuration represents the complete configuration for a container
type Configuration struct {
	Image       string
	Command     []string
	Environment map[string]string
	Mounts      []Mount
	Options     *Options
	Volumes     map[string]Volume
	Version     int
	UpdatedAt   time.Time
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string
	Source      string
	Destination string
	Options     []string
}

// Options defines container runtime options
type Options struct {
	TTY                 bool
	HostNamespaces      []string
	HostResolvconf      bool
	HostHostsFile       bool
	NewPrivileges       bool
	Privileged          bool
	ParentCgroupDevices bool
	Cgroup              string
	MaskedPaths         []string
	ReadonlyPaths       []string
	AllDevicesAllowed   bool
}

// Volume represents a custom volume mount
type Volume struct {
	Source      string
	Destination string
	Options     []string
}

func init() {
	// Register types with gob for serialization
	gob.Register(Configuration{})
	gob.Register(Mount{})
	gob.Register(Options{})
	gob.Register(Volume{})
	gob.Register(map[string]string{})
	gob.Register(map[string]Volume{})
	gob.Register([]string{})
	gob.Register([]Mount{})
}

// Encode serializes the Configuration using gob encoding
func (c *Configuration) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeConfiguration deserializes a Configuration from gob encoding
func DecodeConfiguration(data []byte) (*Configuration, error) {
	var config Configuration
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}
	return &config, nil
}
