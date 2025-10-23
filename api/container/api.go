package container

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralContainerProtocol = "/admiral/container/1.0.0"

// Configuration represents the complete configuration for a container
type Configuration struct {
	Image       string            `gob:"image"`
	Command     []string          `gob:"command"`
	Environment map[string]string `gob:"environment"`
	Mounts      []Mount           `gob:"mounts"`
	Options     *Options          `gob:"options"`
	Volumes     map[string]Volume `gob:"volumes"`
	Version     int               `gob:"version"`
	UpdatedAt   time.Time         `gob:"updatedAt"`
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string   `gob:"type"`
	Source      string   `gob:"source"`
	Destination string   `gob:"destination"`
	Options     []string `gob:"options"`
}

// Options defines container runtime options
type Options struct {
	TTY                 bool     `gob:"tty"`
	HostNamespaces      []string `gob:"hostNamespaces"`
	HostResolvconf      bool     `gob:"hostResolvconf"`
	HostHostsFile       bool     `gob:"hostHostsFile"`
	NewPrivileges       bool     `gob:"newPrivileges"`
	Privileged          bool     `gob:"privileged"`
	ParentCgroupDevices bool     `gob:"parentCgroupDevices"`
	Cgroup              string   `gob:"cgroup"`
	MaskedPaths         []string `gob:"maskedPaths"`
	ReadonlyPaths       []string `gob:"readonlyPaths"`
	AllDevicesAllowed   bool     `gob:"allDevicesAllowed"`
}

// Volume represents a custom volume mount
type Volume struct {
	Source      string   `gob:"source"`
	Destination string   `gob:"destination"`
	Options     []string `gob:"options"`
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
