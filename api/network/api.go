package network

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralNetworkProtocol = "/admiral/network/1.0.0"

type NetworkMessage struct {
	Configuration *NetworkConfiguration `json:"configuration,omitempty" cbor:"configuration,omitempty"`
	Status        *NetworkStatus        `json:"status,omitempty" cbor:"status,omitempty"`
	Command       *NetworkCommand       `json:"command,omitempty" cbor:"command,omitempty"`
	Result        *CommandResult        `json:"result,omitempty" cbor:"result,omitempty"`
	Request       string                `json:"request,omitempty" cbor:"request,omitempty"`
}

// NetworkConfiguration represents the complete intention.
type NetworkConfiguration struct {
	// 1. Hardware Definition: "Turn these things on/off and set modes"
	Interfaces []InterfaceConfig `json:"interfaces" cbor:"interfaces"`

	// 2. Global Client List: "Connect to these if you see them"
	// Any Interface enabled with Type=Wifi & Mode=Client will use these.
	ClientNetworks []ClientNetwork `json:"clientNetworks,omitempty" cbor:"clientNetworks,omitempty"`

	// 3. Virtual Bridges
	Bridges []BridgeConfig `json:"bridges,omitempty" cbor:"bridges,omitempty"`

	// 4. Global DNS (Fallback)
	Nameservers []string `json:"nameservers,omitempty" cbor:"nameservers,omitempty"`

	UpdatedAt time.Time `json:"updatedAt,omitempty" cbor:"updatedAt,omitempty"`
	Version   int       `json:"version,omitempty" cbor:"version,omitempty"`
}

// InterfaceConfig only handles the Physical Device settings.
type InterfaceConfig struct {
	MatchMAC string `json:"matchMac" cbor:"matchMac"`
	Enabled  bool   `json:"enabled" cbor:"enabled"` // Power state

	// Type specific configurations
	Type     string          `json:"type" cbor:"type"` // "ethernet", "wifi", "modem"
	Wifi     *WifiDevice     `json:"wifi,omitempty" cbor:"wifi,omitempty"`
	Ethernet *EthernetConfig `json:"ethernet,omitempty" cbor:"ethernet,omitempty"`
}

// WifiDevice configure the radio card itself, NOT the SSIDs it connects to.
type WifiDevice struct {
	Mode        string `json:"mode" cbor:"mode"`                           // "client" (station) or "ap" (access point)
	CountryCode string `json:"country,omitempty" cbor:"country,omitempty"` // Regulatory domain
	Powersave   bool   `json:"powersave" cbor:"powersave"`                 // Enable power management?

	// If Mode == "ap", this configuration is required.
	// (AP mode is hardware-bound, unlike Client mode)
	AccessPoint *AccessPointConfig `json:"accessPoint,omitempty" cbor:"accessPoint,omitempty"`
}

type EthernetConfig struct {
	// Ethernet is physically bound, so IP config usually lives here.
	IP *IPSettings `json:"ip,omitempty" cbor:"ip,omitempty"`
}

// ClientNetwork defines a target network to connect to (SSID).
// This is decoupled from the hardware.
type ClientNetwork struct {
	SSID     string `json:"ssid" cbor:"ssid"`
	PSK      string `json:"psk,omitempty" cbor:"psk,omitempty"`
	Priority int    `json:"priority,omitempty" cbor:"priority,omitempty"` // Auto-connect order
	Hidden   bool   `json:"hidden,omitempty" cbor:"hidden,omitempty"`

	// Optional: Lock this network to a specific interface if really needed.
	// If empty, any available Wifi interface can use it.
	InterfaceMAC string `json:"interfaceMac,omitempty" cbor:"interfaceMac,omitempty"`

	// How to behave once connected (DHCP vs Static)
	IP *IPSettings `json:"ip,omitempty" cbor:"ip,omitempty"`
}

// AccessPointConfig defines a hotspot hosted BY us.
type AccessPointConfig struct {
	SSID     string      `json:"ssid" cbor:"ssid"`
	PSK      string      `json:"psk,omitempty" cbor:"psk,omitempty"`
	Channel  int         `json:"channel,omitempty" cbor:"channel,omitempty"` // 0 = auto
	Hidden   bool        `json:"hidden,omitempty" cbor:"hidden,omitempty"`
	Security string      `json:"security,omitempty" cbor:"security,omitempty"` // "psk", "none"
	IP       *IPSettings `json:"ip,omitempty" cbor:"ip,omitempty"`             // The Gateway IP for the AP
}

// BridgeConfig for L2 bridging
type BridgeConfig struct {
	Name       string      `json:"name" cbor:"name"`
	MemberMACs []string    `json:"memberMacs" cbor:"memberMacs"`
	IP         *IPSettings `json:"ip,omitempty" cbor:"ip,omitempty"`
}

// IPSettings: Reusable IP Configuration
type IPSettings struct {
	DhcpV4 bool      `json:"dhcpV4" cbor:"dhcpV4"`
	IPv4   *IPConfig `json:"ipv4,omitempty" cbor:"ipv4,omitempty"`
	IPv6   *IPConfig `json:"ipv6,omitempty" cbor:"ipv6,omitempty"`
}

type IPConfig struct {
	Address string   `json:"address" cbor:"address"` // 192.168.1.5/24
	Gateway string   `json:"gateway,omitempty" cbor:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty" cbor:"dns,omitempty"`
}

// --- Status & Command Structures ---

type NetworkStatus struct {
	Interfaces []InterfaceStatus `json:"interfaces" cbor:"interfaces"`
	Error      string            `json:"error,omitempty" cbor:"error,omitempty"`
	ReportedAt time.Time         `json:"reportedAt" cbor:"reportedAt"`
}

type InterfaceStatus struct {
	Name  string          `json:"name" cbor:"name"`
	MAC   string          `json:"mac" cbor:"mac"`
	Type  string          `json:"type" cbor:"type"`
	State string          `json:"state" cbor:"state"` // UP, DOWN
	IPs   []AddressStatus `json:"ips" cbor:"ips"`

	// If connected as a Client:
	ClientState *WifiStatus `json:"clientState,omitempty" cbor:"clientState,omitempty"`
	// If running as AP:
	ApState *WifiStatus `json:"apState,omitempty" cbor:"apState,omitempty"`
}

type AddressStatus struct {
	Address string `json:"address" cbor:"address"`
	Version string `json:"version" cbor:"version"` // v4/v6
}

type WifiStatus struct {
	SSID    string `json:"ssid" cbor:"ssid"`
	Channel int    `json:"channel" cbor:"channel"`
	RSSI    int    `json:"rssi" cbor:"rssi"`
}

type NetworkCommand struct {
	Action string `json:"action" cbor:"action"` // "SCAN"
}

type CommandResult struct {
	Action      string           `json:"action" cbor:"action"`
	Success     bool             `json:"success" cbor:"success"`
	ScanResults []ScannedNetwork `json:"scanResults,omitempty" cbor:"scanResults,omitempty"`
}

type ScannedNetwork struct {
	SSID     string `json:"ssid" cbor:"ssid"`
	Strength int    `json:"strength" cbor:"strength"`
	Security string `json:"security" cbor:"security"`
}

func init() {
	gob.Register(NetworkMessage{})
	gob.Register(NetworkConfiguration{})
	gob.Register(InterfaceConfig{})
	gob.Register(WifiDevice{})
	gob.Register(EthernetConfig{})
	gob.Register(ClientNetwork{})
	gob.Register(AccessPointConfig{})
	gob.Register(BridgeConfig{})
	gob.Register(IPSettings{})
	gob.Register(IPConfig{})
	gob.Register(NetworkStatus{})
	gob.Register(InterfaceStatus{})
	gob.Register(AddressStatus{})
	gob.Register(WifiStatus{})
	gob.Register(ScannedNetwork{})
	gob.Register([]string{})
	gob.Register([]ClientNetwork{})
}

func (m *NetworkMessage) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func DecodeNetworkMessage(data []byte) (*NetworkMessage, error) {
	var msg NetworkMessage
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}
