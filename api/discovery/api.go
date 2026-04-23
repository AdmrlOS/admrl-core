package discovery

// ServiceDiscovery payload announces open ports on a device.
type ServiceDiscovery struct {
	Services []ServiceInfo `json:"services" cbor:"0,keyasint,omitempty"`
}

// ServiceInfo describes a single open port.
type ServiceInfo struct {
	Protocol string `json:"protocol" cbor:"0,keyasint,omitempty"` // e.g., "tcp", "udp"
	Port     int    `json:"port" cbor:"1,keyasint,omitempty"`
}
