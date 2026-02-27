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
	Operation OperationType  `json:"operation" cbor:"operation"`
	Options   map[string]any `json:"options,omitempty" cbor:"options,omitempty"`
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
	Product      *Product           `json:"product,omitempty" cbor:"product,omitempty"`
	BIOS         *BIOS              `json:"bios,omitempty" cbor:"bios,omitempty"`
	Baseboard    *Baseboard         `json:"baseboard,omitempty" cbor:"baseboard,omitempty"`
	Chassis      *Chassis           `json:"chassis,omitempty" cbor:"chassis,omitempty"`
	Topology     *TopologyInfo      `json:"topology,omitempty" cbor:"topology,omitempty"`
	CPUs         []CPU              `json:"cpus,omitempty" cbor:"cpus,omitempty"`
	Memory       []Memory           `json:"memory,omitempty" cbor:"memory,omitempty"`
	GPUs         []GPU              `json:"gpus,omitempty" cbor:"gpus,omitempty"`
	Network      []NetworkInterface `json:"network,omitempty" cbor:"network,omitempty"`
	Disks        []Disk             `json:"disks,omitempty" cbor:"disks,omitempty"`
	PCI          []PCIDevice        `json:"pci,omitempty" cbor:"pci,omitempty"`
	Accelerators []Accelerator      `json:"accelerators,omitempty" cbor:"accelerators,omitempty"`
}

// Product represents the overall system product information.
type Product struct {
	Name         string `json:"name,omitempty" cbor:"name,omitempty"`
	Family       string `json:"family,omitempty" cbor:"family,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"serialNumber,omitempty"`
	UUID         string `json:"uuid,omitempty" cbor:"uuid,omitempty"`
	Version      string `json:"version,omitempty" cbor:"version,omitempty"`
}

// BIOS represents the system's BIOS or firmware information.
type BIOS struct {
	Vendor  string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	Version string `json:"version,omitempty" cbor:"version,omitempty"`
	Date    string `json:"date,omitempty" cbor:"date,omitempty"`
}

// Baseboard represents the main circuit board (motherboard).
type Baseboard struct {
	Product      string `json:"product,omitempty" cbor:"product,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"serialNumber,omitempty"`
	AssetTag     string `json:"assetTag,omitempty" cbor:"assetTag,omitempty"`
	Version      string `json:"version,omitempty" cbor:"version,omitempty"`
}

// Chassis represents the physical enclosure of the system.
type Chassis struct {
	Model           string `json:"model,omitempty" cbor:"model,omitempty"`
	Type            string `json:"type,omitempty" cbor:"type,omitempty"`
	TypeDescription string `json:"typeDescription,omitempty" cbor:"typeDescription,omitempty"`
	Vendor          string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	SerialNumber    string `json:"serialNumber,omitempty" cbor:"serialNumber,omitempty"`
	AssetTag        string `json:"assetTag,omitempty" cbor:"assetTag,omitempty"`
	Version         string `json:"version,omitempty" cbor:"version,omitempty"`
}

// TopologyInfo holds architecture details, including CPU caches and NUMA nodes.
type TopologyInfo struct {
	Architecture string     `json:"architecture,omitempty" cbor:"architecture,omitempty"`
	Caches       []Cache    `json:"caches,omitempty" cbor:"caches,omitempty"`
	NUMANodes    []NUMANode `json:"numaNodes,omitempty" cbor:"numaNodes,omitempty"`
}

// Cache represents a CPU cache.
type Cache struct {
	Level uint8  `json:"level" cbor:"level"`     // e.g. 1, 2, 3
	Type  string `json:"type" cbor:"type"`       // e.g. "Instruction", "Data", "Unified"
	Size  uint64 `json:"sizeKiB" cbor:"sizeKiB"` // in kilobytes
}

// NUMANode represents a NUMA node containing processors and memory.
type NUMANode struct {
	ID         int      `json:"id" cbor:"id"`
	Processors []uint32 `json:"processors,omitempty" cbor:"processors,omitempty"` // IDs of logical processors belonging to this node
	Memory     uint64   `json:"memoryBytes" cbor:"memoryBytes"`                   // Memory size in bytes for this node
}

// CPU represents a processor.
type CPU struct {
	Model     string `json:"model,omitempty" cbor:"model,omitempty"`
	Vendor    string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	Family    string `json:"family,omitempty" cbor:"family,omitempty"`
	Microcode string `json:"microcode,omitempty" cbor:"microcode,omitempty"`
	Cores     uint32 `json:"cores" cbor:"cores"`
	Threads   uint32 `json:"threads" cbor:"threads"`
}

// Memory represents a memory module.
type Memory struct {
	Model        string `json:"model,omitempty" cbor:"model,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"serialNumber,omitempty"`
	Size         uint64 `json:"sizeBytes" cbor:"sizeBytes"` // in bytes
}

// Disk represents a storage device.
type Disk struct {
	Model        string `json:"model,omitempty" cbor:"model,omitempty"`
	Bus          string `json:"bus,omitempty" cbor:"bus,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"serialNumber,omitempty"`
	Size         uint64 `json:"sizeBytes" cbor:"sizeBytes"` // in bytes
}

// NetworkInterface represents a network interface.
type NetworkInterface struct {
	Name        string `json:"name" cbor:"name"`
	MACAddress  string `json:"macAddress,omitempty" cbor:"macAddress,omitempty"`
	IpV4Address string `json:"ipV4Address,omitempty" cbor:"ipV4Address,omitempty"`
	IpV6Address string `json:"ipV6Address,omitempty" cbor:"ipV6Address,omitempty"`
}

// PCIDevice represents a device on the PCI bus.
type PCIDevice struct {
	Address      string `json:"address,omitempty" cbor:"address,omitempty"`
	Class        string `json:"class,omitempty" cbor:"class,omitempty"`
	ClassName    string `json:"className,omitempty" cbor:"className,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	VendorName   string `json:"vendorName,omitempty" cbor:"vendorName,omitempty"`
	Product      string `json:"product,omitempty" cbor:"product,omitempty"`
	ProductName  string `json:"productName,omitempty" cbor:"productName,omitempty"`
	SubclassName string `json:"subclassName,omitempty" cbor:"subclassName,omitempty"`
	Driver       string `json:"driver,omitempty" cbor:"driver,omitempty"`
	Revision     string `json:"revision,omitempty" cbor:"revision,omitempty"`
}

// GPU represents a graphics processing unit.
type GPU struct {
	Model     string     `json:"model,omitempty" cbor:"model,omitempty"`
	Vendor    string     `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	PCIDevice *PCIDevice `json:"pci,omitempty" cbor:"pci,omitempty"`
}

// Accelerator represents a processing accelerator (e.g., for AI/ML).
type Accelerator struct {
	Model     string     `json:"model,omitempty" cbor:"model,omitempty"`
	Vendor    string     `json:"vendor,omitempty" cbor:"vendor,omitempty"`
	PCIDevice *PCIDevice `json:"pci,omitempty" cbor:"pci,omitempty"`
}

// ScreenshotRequest represents a request to capture a screenshot.
type ScreenshotRequest struct {
	Options map[string]any `json:"options,omitempty" cbor:"options,omitempty"`
}

// ScreenshotResponse contains the captured screenshot data.
type ScreenshotResponse struct {
	ImageData []byte `json:"imageData" cbor:"imageData"`
	Format    string `json:"format" cbor:"format"`
	Width     int    `json:"width" cbor:"width"`
	Height    int    `json:"height" cbor:"height"`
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
