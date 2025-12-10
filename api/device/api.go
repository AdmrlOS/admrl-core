package device

import (
	"bytes"
	"encoding/gob"
)

const AdmiralDeviceProtocol = "/admiral/device/1.0.0"
const AdmiralDeviceSpecProtocol = "/admiral/device/spec/1.0.0"
const AdmiralDeviceScreenshotProtocol = "/admiral/device/screenshot/1.0.0"

// Control represents device-level control operations
type Control struct {
	Operation OperationType
	Options   map[string]any
}

// OperationType defines the type of device operation
type OperationType string

const (
	OperationReboot   OperationType = "reboot"
	OperationShutdown OperationType = "shutdown"
	OperationUpdate   OperationType = "update"
	// OperationReset is a destructive operation that performs a factory reset on the device.
	OperationReset OperationType = "reset"
	// OperationUnpair is a destructive operation that removes pairing with the control plane.
	OperationUnpair OperationType = "unpair"
)

// Specification holds the detailed hardware specification of a device.
// It is inspired by the various components discoverable by libraries like ghw.
type Specification struct {
	Product      *Product
	BIOS         *BIOS
	Baseboard    *Baseboard
	Chassis      *Chassis
	Topology     *TopologyInfo
	CPUs         []CPU
	Memory       []Memory
	GPUs         []GPU
	Network      []NetworkInterface
	Disks        []Disk
	PCI          []PCIDevice
	Accelerators []Accelerator
}

// Product represents the overall system product information.
type Product struct {
	Name         string
	Family       string
	Vendor       string
	SerialNumber string
	UUID         string
	Version      string
}

// BIOS represents the system's BIOS or firmware information.
type BIOS struct {
	Vendor  string
	Version string
	Date    string
}

// Baseboard represents the main circuit board (motherboard).
type Baseboard struct {
	Product      string
	Vendor       string
	SerialNumber string
	AssetTag     string
	Version      string
}

// Chassis represents the physical enclosure of the system.
type Chassis struct {
	Model           string
	Type            string
	TypeDescription string
	Vendor          string
	SerialNumber    string
	AssetTag        string
	Version         string
}

// TopologyInfo holds architecture details, including CPU caches and NUMA nodes.
type TopologyInfo struct {
	Architecture string
	Caches       []Cache
	NUMANodes    []NUMANode
}

// Cache represents a CPU cache.
type Cache struct {
	Level uint8  // e.g. 1, 2, 3
	Type  string // e.g. "Instruction", "Data", "Unified"
	Size  uint64 // in kilobytes
}

// NUMANode represents a NUMA node containing processors and memory.
type NUMANode struct {
	ID         int
	Processors []uint32 // IDs of logical processors belonging to this node
	Memory     uint64   // Memory size in bytes for this node
}

// CPU represents a processor.
type CPU struct {
	Model     string
	Vendor    string
	Family    string
	Microcode string
	Cores     uint32
	Threads   uint32
}

// Memory represents a memory module.
type Memory struct {
	Model        string
	SerialNumber string
	Size         uint64 // in bytes
}

// Disk represents a storage device.
type Disk struct {
	Model        string
	Bus          string
	SerialNumber string
	Size         uint64 // in bytes
}

// NetworkInterface represents a network interface.
type NetworkInterface struct {
	Name        string
	MACAddress  string
	IpV4Address string
	IpV6Address string
}

// PCIDevice represents a device on the PCI bus.
type PCIDevice struct {
	Address      string
	Class        string
	ClassName    string
	Vendor       string
	VendorName   string
	Product      string
	ProductName  string
	SubclassName string
	Driver       string
	Revision     string
}

// GPU represents a graphics processing unit.
type GPU struct {
	Model     string
	Vendor    string
	PCIDevice *PCIDevice // Link to PCI info
}

// Accelerator represents a processing accelerator (e.g., for AI/ML).
type Accelerator struct {
	Model     string
	Vendor    string
	PCIDevice *PCIDevice // Link to PCI info
}

// ScreenshotRequest represents a request to capture a screenshot.
// This is part of the request-response flow for screenshots.
type ScreenshotRequest struct {
	// Options for the screenshot, e.g., which display to capture.
	// Key: "display", Value: int (e.g., 0 for primary)
	// Key: "format", Value: string (e.g., "png", "jpeg")
	Options map[string]any
}

// ScreenshotResponse contains the captured screenshot data.
// This is the response part of the request-response flow.
type ScreenshotResponse struct {
	// Image data of the screenshot.
	ImageData []byte
	// Format of the image, e.g., "png", "jpeg".
	Format string
	// Width of the image in pixels.
	Width int
	// Height of the image in pixels.
	Height int
}

func init() {
	// Register types with gob for serialization
	gob.Register(Control{})
	gob.Register(map[string]any{})
	gob.Register(Specification{})
	gob.Register(Product{})
	gob.Register(BIOS{})
	gob.Register(Baseboard{})
	gob.Register(Chassis{})
	gob.Register(TopologyInfo{})
	gob.Register(Cache{})
	gob.Register(NUMANode{})
	gob.Register(CPU{})
	gob.Register(Memory{})
	gob.Register(GPU{})
	gob.Register(NetworkInterface{})
	gob.Register(Disk{})
	gob.Register(PCIDevice{})
	gob.Register(Accelerator{})
	gob.Register(ScreenshotRequest{})
	gob.Register(ScreenshotResponse{})
}

// Encode serializes the Control using gob encoding
func (c *Control) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeControl deserializes Control from gob encoding
func DecodeControl(data []byte) (*Control, error) {
	var control Control
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&control); err != nil {
		return nil, err
	}
	return &control, nil
}

// Encode serializes the Specification using gob encoding
func (s *Specification) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeSpecification deserializes Specification from gob encoding
func DecodeSpecification(data []byte) (*Specification, error) {
	var spec Specification
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

// Encode serializes the ScreenshotRequest using gob encoding
func (r *ScreenshotRequest) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeScreenshotRequest deserializes ScreenshotRequest from gob encoding
func DecodeScreenshotRequest(data []byte) (*ScreenshotRequest, error) {
	var req ScreenshotRequest
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&req); err != nil {
		return nil, err
	}
	return &req, nil
}

// Encode serializes the ScreenshotResponse using gob encoding
func (r *ScreenshotResponse) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeScreenshotResponse deserializes ScreenshotResponse from gob encoding
func DecodeScreenshotResponse(data []byte) (*ScreenshotResponse, error) {
	var resp ScreenshotResponse
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
