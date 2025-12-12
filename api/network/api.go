package network

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralNetworkProtocol = "/admiral/network/1.0.0"

type NetworkMessage struct {
	Configuration *NetworkConfiguration `json:"configuration,omitempty"`
	Status        *NetworkStatus        `json:"status,omitempty"`
	Command       *NetworkCommand       `json:"command,omitempty"`
	Result        *CommandResult        `json:"result,omitempty"`
	Request       string                `json:"request,omitempty"`
}

// NetworkConfiguration defines the desired state.
type NetworkConfiguration struct {
	// Physical interfaces matched by hardware MAC address
	Interfaces []InterfaceConfig `json:"interfaces"`

	// Virtual interfaces (Bridges) created by the system
	Bridges []BridgeConfig `json:"bridges,omitempty"`

	// Global settings
	Nameservers []string  `json:"nameservers,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt,omitempty"`
	Version     int       `json:"version,omitempty"`
}

// InterfaceConfig targets a specific hardware device via MAC.
type InterfaceConfig struct {
	// The unique hardware identifier to apply this config to.
	MatchMAC string `json:"matchMac"`

	// Optional: force a specific logical name (e.g., rename to "lan0")
	DesiredName string `json:"desiredName,omitempty"`

	Type    string `json:"type"`    // "ethernet", "wifi"
	Enabled bool   `json:"enabled"` // true = up, false = down

	// Network Layer
	DhcpV4 bool      `json:"dhcpV4"`
	IPv4   *IPConfig `json:"ipv4,omitempty"` // Used if DhcpV4 is false
	IPv6   *IPConfig `json:"ipv6,omitempty"`

	// Wireless Configuration
	Wifi *WifiConfig `json:"wifi,omitempty"`
}

// BridgeConfig defines a virtual bridge interface.
type BridgeConfig struct {
	Name string `json:"name"` // e.g. "br0", "docker0"

	// List of MAC addresses that should be slaves to this bridge
	MemberMACs []string `json:"memberMacs"`

	// The Bridge itself needs IP configuration (the members become L2 passthroughs)
	DhcpV4 bool      `json:"dhcpV4"`
	IPv4   *IPConfig `json:"ipv4,omitempty"`
}

type IPConfig struct {
	Address string   `json:"address"` // CIDR: 192.168.1.50/24
	Gateway string   `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
}

type WifiConfig struct {
	SSID     string `json:"ssid"`
	PSK      string `json:"psk,omitempty"`
	Mode     string `json:"mode,omitempty"`     // "infrastructure" (client), "ap" (access point)
	Hidden   bool   `json:"hidden,omitempty"`   // Scan hidden networks?
	Priority int    `json:"priority,omitempty"` // Preferred network priority
	Security string `json:"security,omitempty"` // "psk", "none", "ieee8021x"
}

// NetworkStatus reports the actual runtime state.
type NetworkStatus struct {
	Interfaces []InterfaceStatus `json:"interfaces"`
	Error      string            `json:"error,omitempty"`
	ReportedAt time.Time         `json:"reportedAt"`
}

type InterfaceStatus struct {
	// Identity
	Name string `json:"name"` // Current OS name (eth0)
	MAC  string `json:"mac"`  // Hardware address
	Type string `json:"type"` // "ethernet", "wifi", "bridge"

	// State
	State   string `json:"state"`            // "up", "down", "unknown"
	Carrier bool   `json:"carrier"`          // Physical link detected?
	Master  string `json:"master,omitempty"` // If part of a bridge, which one?

	// IP Info
	IPv4 []IPStatus `json:"ipv4"`
	IPv6 []IPStatus `json:"ipv6"`

	// Wifi specific details
	Wifi *WifiStatus `json:"wifi,omitempty"`
}

type IPStatus struct {
	Address string `json:"address"` // CIDR
	Dynamic bool   `json:"dynamic"` // True if from DHCP
}

type WifiStatus struct {
	ConnectedSSID string `json:"connectedSsid,omitempty"`
	Frequency     int    `json:"frequency"`
	RSSI          int    `json:"rssi"`
}

// Commands (Scan, etc.)
type NetworkCommand struct {
	Action    string `json:"action"`              // "SCAN", "RENEW"
	TargetMAC string `json:"targetMac,omitempty"` // Which interface to use
}

type CommandResult struct {
	Action      string        `json:"action"`
	Success     bool          `json:"success"`
	ScanResults []AccessPoint `json:"scanResults,omitempty"`
}

type AccessPoint struct {
	SSID      string `json:"ssid"`
	Strength  int    `json:"strength"` // 0-100 or dBm
	Security  string `json:"security"`
	Frequency int    `json:"frequency"`
}

func init() {
	gob.Register(NetworkMessage{})
	gob.Register(NetworkConfiguration{})
	gob.Register(InterfaceConfig{})
	gob.Register(BridgeConfig{})
	gob.Register(IPConfig{})
	gob.Register(WifiConfig{})
	gob.Register(NetworkStatus{})
	gob.Register(InterfaceStatus{})
	gob.Register(WifiStatus{})
	gob.Register(CommandResult{})
	gob.Register(AccessPoint{})
	gob.Register([]string{})
}

// Encode serializes the NetworkMessage using gob encoding
func (m *NetworkMessage) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeNetworkMessage deserializes a NetworkMessage from gob encoding
func DecodeNetworkMessage(data []byte) (*NetworkMessage, error) {
	var msg NetworkMessage
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}
