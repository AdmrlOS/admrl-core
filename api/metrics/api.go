package metrics

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralMetricsProtocol = "/admiral/metrics/1.0.0"

// DeviceMetrics represents comprehensive system metrics from a device
type DeviceMetrics struct {
	Timestamp time.Time         `gob:"timestamp"`
	DeviceID  string            `gob:"deviceID"`
	CPU       *CPUMetrics       `gob:"cpu,omitempty"`
	Memory    *MemoryMetrics    `gob:"memory,omitempty"`
	Disk      []DiskMetrics     `gob:"disk,omitempty"`
	Network   *NetworkMetrics   `gob:"network,omitempty"`
	Container *ContainerMetrics `gob:"container,omitempty"`
	System    *SystemMetrics    `gob:"system,omitempty"`
	Processes *ProcessMetrics   `gob:"processes,omitempty"`
}

// CPUMetrics represents CPU usage statistics
type CPUMetrics struct {
	UsagePercent    float64   `gob:"usagePercent,omitempty"`
	CoreCount       int       `gob:"coreCount,omitempty"`
	PerCoreUsage    []float64 `gob:"perCoreUsage,omitempty"`
	LoadAverage1    float64   `gob:"loadAverage1,omitempty"`
	LoadAverage5    float64   `gob:"loadAverage5,omitempty"`
	LoadAverage15   float64   `gob:"loadAverage15,omitempty"`
	ContextSwitches int64     `gob:"contextSwitches,omitempty"`
	Interrupts      int64     `gob:"interrupts,omitempty"`
}

// MemoryMetrics represents memory usage statistics
type MemoryMetrics struct {
	TotalBytes     uint64  `gob:"totalBytes,omitempty"`
	UsedBytes      uint64  `gob:"usedBytes,omitempty"`
	FreeBytes      uint64  `gob:"freeBytes,omitempty"`
	AvailableBytes uint64  `gob:"availableBytes,omitempty"`
	UsagePercent   float64 `gob:"usagePercent,omitempty"`
	SwapTotalBytes uint64  `gob:"swapTotalBytes,omitempty"`
	SwapUsedBytes  uint64  `gob:"swapUsedBytes,omitempty"`
	SwapFreeBytes  uint64  `gob:"swapFreeBytes,omitempty"`
	BufferedBytes  uint64  `gob:"bufferedBytes,omitempty"`
	CachedBytes    uint64  `gob:"cachedBytes,omitempty"`
}

// DiskMetrics represents disk usage statistics for a mount point
type DiskMetrics struct {
	Device       string  `gob:"device,omitempty"`
	MountPoint   string  `gob:"mountPoint,omitempty"`
	FSType       string  `gob:"fsType,omitempty"`
	TotalBytes   uint64  `gob:"totalBytes,omitempty"`
	UsedBytes    uint64  `gob:"usedBytes,omitempty"`
	FreeBytes    uint64  `gob:"freeBytes,omitempty"`
	UsagePercent float64 `gob:"usagePercent,omitempty"`
	InodesTotal  uint64  `gob:"inodesTotal,omitempty"`
	InodesUsed   uint64  `gob:"inodesUsed,omitempty"`
	InodesFree   uint64  `gob:"inodesFree,omitempty"`
	ReadBytes    uint64  `gob:"readBytes,omitempty"`
	WriteBytes   uint64  `gob:"writeBytes,omitempty"`
	ReadOps      uint64  `gob:"readOps,omitempty"`
	WriteOps     uint64  `gob:"writeOps,omitempty"`
}

// NetworkMetrics represents network usage statistics
type NetworkMetrics struct {
	Interfaces     []NetworkInterfaceMetrics `gob:"interfaces,omitempty"`
	TotalRxBytes   uint64                    `gob:"totalRxBytes,omitempty"`
	TotalTxBytes   uint64                    `gob:"totalTxBytes,omitempty"`
	TotalRxPackets uint64                    `gob:"totalRxPackets,omitempty"`
	TotalTxPackets uint64                    `gob:"totalTxPackets,omitempty"`
	TotalRxErrors  uint64                    `gob:"totalRxErrors,omitempty"`
	TotalTxErrors  uint64                    `gob:"totalTxErrors,omitempty"`
	TotalRxDropped uint64                    `gob:"totalRxDropped,omitempty"`
	TotalTxDropped uint64                    `gob:"totalTxDropped,omitempty"`
}

// NetworkInterfaceMetrics represents metrics for a single network interface
type NetworkInterfaceMetrics struct {
	Name      string `gob:"name,omitempty"`
	RxBytes   uint64 `gob:"rxBytes,omitempty"`
	TxBytes   uint64 `gob:"txBytes,omitempty"`
	RxPackets uint64 `gob:"rxPackets,omitempty"`
	TxPackets uint64 `gob:"txPackets,omitempty"`
	RxErrors  uint64 `gob:"rxErrors,omitempty"`
	TxErrors  uint64 `gob:"txErrors,omitempty"`
	RxDropped uint64 `gob:"rxDropped,omitempty"`
	TxDropped uint64 `gob:"txDropped,omitempty"`
	MTU       int    `gob:"mtu,omitempty"`
	Speed     int64  `gob:"speed,omitempty"` // Mbps
	IsUp      bool   `gob:"isUp,omitempty"`
}

// ContainerMetrics represents container-specific metrics
type ContainerMetrics struct {
	ContainerID     string  `gob:"containerID,omitempty"`
	ContainerName   string  `gob:"containerName,omitempty"`
	Image           string  `gob:"image,omitempty"`
	Status          string  `gob:"status,omitempty"`
	CPUPercent      float64 `gob:"cpuPercent,omitempty"`
	MemoryUsed      uint64  `gob:"memoryUsed,omitempty"`
	MemoryLimit     uint64  `gob:"memoryLimit,omitempty"`
	MemoryPercent   float64 `gob:"memoryPercent,omitempty"`
	NetworkRxBytes  uint64  `gob:"networkRxBytes,omitempty"`
	NetworkTxBytes  uint64  `gob:"networkTxBytes,omitempty"`
	BlockReadBytes  uint64  `gob:"blockReadBytes,omitempty"`
	BlockWriteBytes uint64  `gob:"blockWriteBytes,omitempty"`
	PIDs            int     `gob:"pids,omitempty"`
}

// SystemMetrics represents general system metrics
type SystemMetrics struct {
	Uptime             time.Duration `gob:"uptime,omitempty"`
	BootTime           time.Time     `gob:"bootTime,omitempty"`
	Hostname           string        `gob:"hostname,omitempty"`
	OSName             string        `gob:"osName,omitempty"`
	OSVersion          string        `gob:"osVersion,omitempty"`
	KernelVersion      string        `gob:"kernelVersion,omitempty"`
	Platform           string        `gob:"platform,omitempty"`
	Architecture       string        `gob:"architecture,omitempty"`
	Temperature        float64       `gob:"temperature,omitempty"` // Celsius
	VirtualizationType string        `gob:"virtualizationType,omitempty"`
}

// ProcessMetrics represents process-level metrics
type ProcessMetrics struct {
	TotalProcesses    int `gob:"totalProcesses,omitempty"`
	RunningProcesses  int `gob:"runningProcesses,omitempty"`
	SleepingProcesses int `gob:"sleepingProcesses,omitempty"`
	ZombieProcesses   int `gob:"zombieProcesses,omitempty"`
	StoppedProcesses  int `gob:"stoppedProcesses,omitempty"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(DeviceMetrics{})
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
