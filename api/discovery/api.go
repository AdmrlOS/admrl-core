package discovery

// ServiceDiscovery payload announces open ports on a device.
type ServiceDiscovery struct {
	Services []ServiceInfo `json:"services" cbor:"0,keyasint,omitempty"`
}

// ServiceInfo describes a single open port.
type ServiceInfo struct {
	Protocol string `json:"protocol" cbor:"0,keyasint,omitempty"` // e.g., "tcp", "udp"
	Port     int    `json:"port" cbor:"1,keyasint,omitempty"`
	// Address is the bound address of the listener (e.g. 0.0.0.0, 127.0.0.1),
	// empty on older firmware.
	Address string `json:"address,omitempty" cbor:"2,keyasint,omitempty"`
	// Service is the service of a multi-service workload that owns the
	// listener; empty for a single-container workload and on older firmware.
	Service string `json:"service,omitempty" cbor:"3,keyasint,omitempty"`
}
