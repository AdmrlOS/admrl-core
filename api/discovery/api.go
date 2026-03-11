package discovery

import (
	"bytes"
	"encoding/gob"
)

const AdmiralDiscoveryProtocol = "/admiral/discovery/1.0.0"

// ServiceDiscovery payload announces open ports on a device.
type ServiceDiscovery struct {
	Services []ServiceInfo `json:"services" cbor:"0,keyasint,omitempty"`
}

// ServiceInfo describes a single open port.
type ServiceInfo struct {
	Protocol string `json:"protocol" cbor:"0,keyasint,omitempty"` // e.g., "tcp", "udp"
	Port     int    `json:"port" cbor:"1,keyasint,omitempty"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(ServiceDiscovery{})
	gob.Register(ServiceInfo{})
	gob.Register([]ServiceInfo{})
}

// Encode serializes the ServiceDiscovery payload using gob encoding
func (s *ServiceDiscovery) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeServiceDiscovery deserializes ServiceDiscovery from gob encoding
func DecodeServiceDiscovery(data []byte) (*ServiceDiscovery, error) {
	var discovery ServiceDiscovery
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&discovery); err != nil {
		return nil, err
	}
	return &discovery, nil
}
