package metrics

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralMetricsProtocol = "/admiral/metrics/1.0.0"
const AdmiralMetricsBatchProtocol = "/admiral/metrics/batch/1.0.0"

// DeviceMetrics represents comprehensive system metrics from a device
type DeviceMetrics struct {
	Timestamp time.Time
	DeviceID  string
	CPU       *CPUMetrics
	Memory    *MemoryMetrics
	Disk      []DiskMetrics
	Network   *NetworkMetrics
	Container *ContainerMetrics
	System    *SystemMetrics
	Processes *ProcessMetrics
}

// CPUMetrics represents CPU usage statistics
type CPUMetrics struct {
	UsagePercent    float64
	CoreCount       int
	PerCoreUsage    []float64
	LoadAverage1    float64
	LoadAverage5    float64
	LoadAverage15   float64
	ContextSwitches int64
	Interrupts      int64
}

// MemoryMetrics represents memory usage statistics
type MemoryMetrics struct {
	TotalBytes     uint64
	UsedBytes      uint64
	FreeBytes      uint64
	AvailableBytes uint64
	UsagePercent   float64
	SwapTotalBytes uint64
	SwapUsedBytes  uint64
	SwapFreeBytes  uint64
	BufferedBytes  uint64
	CachedBytes    uint64
}

// DiskMetrics represents disk usage statistics for a mount point
type DiskMetrics struct {
	Device       string
	MountPoint   string
	FSType       string
	TotalBytes   uint64
	UsedBytes    uint64
	FreeBytes    uint64
	UsagePercent float64
	InodesTotal  uint64
	InodesUsed   uint64
	InodesFree   uint64
	ReadBytes    uint64
	WriteBytes   uint64
	ReadOps      uint64
	WriteOps     uint64
}

// NetworkMetrics represents network usage statistics
type NetworkMetrics struct {
	Interfaces     []NetworkInterfaceMetrics
	TotalRxBytes   uint64
	TotalTxBytes   uint64
	TotalRxPackets uint64
	TotalTxPackets uint64
	TotalRxErrors  uint64
	TotalTxErrors  uint64
	TotalRxDropped uint64
	TotalTxDropped uint64
}

// NetworkInterfaceMetrics represents metrics for a single network interface
type NetworkInterfaceMetrics struct {
	MAC          string
	RxBytes      uint64
	TxBytes      uint64
	RxPackets    uint64
	TxPackets    uint64
	RxErrors     uint64
	TxErrors     uint64
	RxDropped    uint64
	TxDropped    uint64
	MTU          int
	Speed        int64 // Mbps
	IsUp         bool
	LinkQuality  int
	SignalLevel  int
	NoiseLevel   int
	TxRetry      int
	MissedBeacon int
}

// ContainerMetrics represents container-specific metrics
type ContainerMetrics struct {
	ContainerID     string
	ContainerName   string
	Image           string
	Status          string
	CPUPercent      float64
	MemoryUsed      uint64
	MemoryLimit     uint64
	MemoryPercent   float64
	NetworkRxBytes  uint64
	NetworkTxBytes  uint64
	BlockReadBytes  uint64
	BlockWriteBytes uint64
	PIDs            int
}

// SystemMetrics represents general system metrics
type SystemMetrics struct {
	Uptime       time.Duration
	BootTime     time.Time
	Temperature  float64            // Celsius (Max/Hotspot)
	Temperatures map[string]float64 // Detailed sensor readings
}

// ProcessMetrics represents process-level metrics
type ProcessMetrics struct {
	TotalProcesses    int
	RunningProcesses  int
	SleepingProcesses int
	ZombieProcesses   int
	StoppedProcesses  int
}

func init() {
	// Register types with gob for serialization
	gob.Register(DeviceMetrics{})
	gob.Register([]DeviceMetrics{})
	gob.Register(&CPUMetrics{})
	gob.Register(&MemoryMetrics{})
	gob.Register(DiskMetrics{})
	gob.Register(&NetworkMetrics{})
	gob.Register(NetworkInterfaceMetrics{})
	gob.Register(&ContainerMetrics{})
	gob.Register(&SystemMetrics{})
	gob.Register(&ProcessMetrics{})
	gob.Register([]DiskMetrics{})
	gob.Register([]NetworkInterfaceMetrics{})
	gob.Register([]float64{})
	gob.Register(map[string]float64{})
}

// Encode serializes the DeviceMetrics using gob encoding
func (m *DeviceMetrics) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeDeviceMetrics deserializes DeviceMetrics from gob encoding
func DecodeDeviceMetrics(data []byte) (*DeviceMetrics, error) {
	var metrics DeviceMetrics
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&metrics); err != nil {
		return nil, err
	}
	return &metrics, nil
}
