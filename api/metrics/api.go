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
	Timestamp time.Time         `json:"timestamp" cbor:"timestamp"`
	DeviceID  string            `json:"deviceId" cbor:"deviceId"`
	CPU       *CPUMetrics       `json:"cpu,omitempty" cbor:"cpu,omitempty"`
	Memory    *MemoryMetrics    `json:"memory,omitempty" cbor:"memory,omitempty"`
	Disk      []DiskMetrics     `json:"disk,omitempty" cbor:"disk,omitempty"`
	Network   *NetworkMetrics   `json:"network,omitempty" cbor:"network,omitempty"`
	Container *ContainerMetrics `json:"container,omitempty" cbor:"container,omitempty"`
	System    *SystemMetrics    `json:"system,omitempty" cbor:"system,omitempty"`
	Processes *ProcessMetrics   `json:"processes,omitempty" cbor:"processes,omitempty"`
}

// CPUMetrics represents CPU usage statistics
type CPUMetrics struct {
	UsagePercent    float64   `json:"usagePercent" cbor:"usagePercent"`
	CoreCount       int       `json:"coreCount" cbor:"coreCount"`
	PerCoreUsage    []float64 `json:"perCoreUsage,omitempty" cbor:"perCoreUsage,omitempty"`
	LoadAverage1    float64   `json:"loadAverage1" cbor:"loadAverage1"`
	LoadAverage5    float64   `json:"loadAverage5" cbor:"loadAverage5"`
	LoadAverage15   float64   `json:"loadAverage15" cbor:"loadAverage15"`
	ContextSwitches int64     `json:"contextSwitches" cbor:"contextSwitches"`
	Interrupts      int64     `json:"interrupts" cbor:"interrupts"`
}

// MemoryMetrics represents memory usage statistics
type MemoryMetrics struct {
	TotalBytes     uint64  `json:"totalBytes" cbor:"totalBytes"`
	UsedBytes      uint64  `json:"usedBytes" cbor:"usedBytes"`
	FreeBytes      uint64  `json:"freeBytes" cbor:"freeBytes"`
	AvailableBytes uint64  `json:"availableBytes" cbor:"availableBytes"`
	UsagePercent   float64 `json:"usagePercent" cbor:"usagePercent"`
	SwapTotalBytes uint64  `json:"swapTotalBytes" cbor:"swapTotalBytes"`
	SwapUsedBytes  uint64  `json:"swapUsedBytes" cbor:"swapUsedBytes"`
	SwapFreeBytes  uint64  `json:"swapFreeBytes" cbor:"swapFreeBytes"`
	BufferedBytes  uint64  `json:"bufferedBytes" cbor:"bufferedBytes"`
	CachedBytes    uint64  `json:"cachedBytes" cbor:"cachedBytes"`
}

// DiskMetrics represents disk usage statistics for a mount point
type DiskMetrics struct {
	Device       string  `json:"device" cbor:"device"`
	MountPoint   string  `json:"mountPoint" cbor:"mountPoint"`
	FSType       string  `json:"fsType" cbor:"fsType"`
	TotalBytes   uint64  `json:"totalBytes" cbor:"totalBytes"`
	UsedBytes    uint64  `json:"usedBytes" cbor:"usedBytes"`
	FreeBytes    uint64  `json:"freeBytes" cbor:"freeBytes"`
	UsagePercent float64 `json:"usagePercent" cbor:"usagePercent"`
	InodesTotal  uint64  `json:"inodesTotal" cbor:"inodesTotal"`
	InodesUsed   uint64  `json:"inodesUsed" cbor:"inodesUsed"`
	InodesFree   uint64  `json:"inodesFree" cbor:"inodesFree"`
	ReadBytes    uint64  `json:"readBytes" cbor:"readBytes"`
	WriteBytes   uint64  `json:"writeBytes" cbor:"writeBytes"`
	ReadOps      uint64  `json:"readOps" cbor:"readOps"`
	WriteOps     uint64  `json:"writeOps" cbor:"writeOps"`
}

// NetworkMetrics represents network usage statistics
type NetworkMetrics struct {
	Interfaces     []NetworkInterfaceMetrics `json:"interfaces,omitempty" cbor:"interfaces,omitempty"`
	TotalRxBytes   uint64                    `json:"totalRxBytes" cbor:"totalRxBytes"`
	TotalTxBytes   uint64                    `json:"totalTxBytes" cbor:"totalTxBytes"`
	TotalRxPackets uint64                    `json:"totalRxPackets" cbor:"totalRxPackets"`
	TotalTxPackets uint64                    `json:"totalTxPackets" cbor:"totalTxPackets"`
	TotalRxErrors  uint64                    `json:"totalRxErrors" cbor:"totalRxErrors"`
	TotalTxErrors  uint64                    `json:"totalTxErrors" cbor:"totalTxErrors"`
	TotalRxDropped uint64                    `json:"totalRxDropped" cbor:"totalRxDropped"`
	TotalTxDropped uint64                    `json:"totalTxDropped" cbor:"totalTxDropped"`
}

// NetworkInterfaceMetrics represents metrics for a single network interface
type NetworkInterfaceMetrics struct {
	MAC          string `json:"mac" cbor:"mac"`
	RxBytes      uint64 `json:"rxBytes" cbor:"rxBytes"`
	TxBytes      uint64 `json:"txBytes" cbor:"txBytes"`
	RxPackets    uint64 `json:"rxPackets" cbor:"rxPackets"`
	TxPackets    uint64 `json:"txPackets" cbor:"txPackets"`
	RxErrors     uint64 `json:"rxErrors" cbor:"rxErrors"`
	TxErrors     uint64 `json:"txErrors" cbor:"txErrors"`
	RxDropped    uint64 `json:"rxDropped" cbor:"rxDropped"`
	TxDropped    uint64 `json:"txDropped" cbor:"txDropped"`
	MTU          int    `json:"mtu" cbor:"mtu"`
	Speed        int64  `json:"speed" cbor:"speed"` // Mbps
	IsUp         bool   `json:"isUp" cbor:"isUp"`
	LinkQuality  int    `json:"linkQuality" cbor:"linkQuality"`
	SignalLevel  int    `json:"signalLevel" cbor:"signalLevel"`
	NoiseLevel   int    `json:"noiseLevel" cbor:"noiseLevel"`
	TxRetry      int    `json:"txRetry" cbor:"txRetry"`
	MissedBeacon int    `json:"missedBeacon" cbor:"missedBeacon"`
}

// ContainerMetrics represents container-specific metrics
type ContainerMetrics struct {
	ContainerID     string  `json:"containerId" cbor:"containerId"`
	ContainerName   string  `json:"containerName" cbor:"containerName"`
	Image           string  `json:"image" cbor:"image"`
	Status          string  `json:"status" cbor:"status"`
	CPUPercent      float64 `json:"cpuPercent" cbor:"cpuPercent"`
	MemoryUsed      uint64  `json:"memoryUsed" cbor:"memoryUsed"`
	MemoryLimit     uint64  `json:"memoryLimit" cbor:"memoryLimit"`
	MemoryPercent   float64 `json:"memoryPercent" cbor:"memoryPercent"`
	NetworkRxBytes  uint64  `json:"networkRxBytes" cbor:"networkRxBytes"`
	NetworkTxBytes  uint64  `json:"networkTxBytes" cbor:"networkTxBytes"`
	BlockReadBytes  uint64  `json:"blockReadBytes" cbor:"blockReadBytes"`
	BlockWriteBytes uint64  `json:"blockWriteBytes" cbor:"blockWriteBytes"`
	PIDs            int     `json:"pids" cbor:"pids"`
}

// SystemMetrics represents general system metrics
type SystemMetrics struct {
	Uptime       time.Duration      `json:"uptime" cbor:"uptime"`
	BootTime     time.Time          `json:"bootTime" cbor:"bootTime"`
	Temperature  float64            `json:"temperature" cbor:"temperature"`   // Celsius (Max/Hotspot)
	Temperatures map[string]float64 `json:"temperatures" cbor:"temperatures"` // Detailed sensor readings
}

// ProcessMetrics represents process-level metrics
type ProcessMetrics struct {
	TotalProcesses    int `json:"totalProcesses" cbor:"totalProcesses"`
	RunningProcesses  int `json:"runningProcesses" cbor:"runningProcesses"`
	SleepingProcesses int `json:"sleepingProcesses" cbor:"sleepingProcesses"`
	ZombieProcesses   int `json:"zombieProcesses" cbor:"zombieProcesses"`
	StoppedProcesses  int `json:"stoppedProcesses" cbor:"stoppedProcesses"`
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
