package metrics

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralMetricsProtocol = "/admiral/metrics/1.0.0"

// DeviceMetrics represents comprehensive system metrics from a device
type DeviceMetrics struct {
	Timestamp time.Time        `gob:"timestamp"`
	DeviceID  string           `gob:"deviceID"`
	CPU       CPUMetrics       `gob:"cpu"`
	Memory    MemoryMetrics    `gob:"memory"`
	Disk      []DiskMetrics    `gob:"disk"`
	Network   NetworkMetrics   `gob:"network"`
	Container ContainerMetrics `gob:"container,omitempty"`
	System    SystemMetrics    `gob:"system"`
	Processes ProcessMetrics   `gob:"processes"`
}

// CPUMetrics represents CPU usage statistics
type CPUMetrics struct {
	UsagePercent    float64   `gob:"usagePercent"`
	CoreCount       int       `gob:"coreCount"`
	PerCoreUsage    []float64 `gob:"perCoreUsage,omitempty"`
	LoadAverage1    float64   `gob:"loadAverage1"`
	LoadAverage5    float64   `gob:"loadAverage5"`
	LoadAverage15   float64   `gob:"loadAverage15"`
	ContextSwitches int64     `gob:"contextSwitches,omitempty"`
	Interrupts      int64     `gob:"interrupts,omitempty"`
}

// MemoryMetrics represents memory usage statistics
type MemoryMetrics struct {
	TotalBytes     uint64  `gob:"totalBytes"`
	UsedBytes      uint64  `gob:"usedBytes"`
	FreeBytes      uint64  `gob:"freeBytes"`
	AvailableBytes uint64  `gob:"availableBytes"`
	UsagePercent   float64 `gob:"usagePercent"`
	SwapTotalBytes uint64  `gob:"swapTotalBytes"`
	SwapUsedBytes  uint64  `gob:"swapUsedBytes"`
	SwapFreeBytes  uint64  `gob:"swapFreeBytes"`
	BufferedBytes  uint64  `gob:"bufferedBytes,omitempty"`
	CachedBytes    uint64  `gob:"cachedBytes,omitempty"`
}

// DiskMetrics represents disk usage statistics for a mount point
type DiskMetrics struct {
	Device       string  `gob:"device"`
	MountPoint   string  `gob:"mountPoint"`
	FSType       string  `gob:"fsType"`
	TotalBytes   uint64  `gob:"totalBytes"`
	UsedBytes    uint64  `gob:"usedBytes"`
	FreeBytes    uint64  `gob:"freeBytes"`
	UsagePercent float64 `gob:"usagePercent"`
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
	Interfaces     []NetworkInterfaceMetrics `gob:"interfaces"`
	TotalRxBytes   uint64                    `gob:"totalRxBytes"`
	TotalTxBytes   uint64                    `gob:"totalTxBytes"`
	TotalRxPackets uint64                    `gob:"totalRxPackets"`
	TotalTxPackets uint64                    `gob:"totalTxPackets"`
	TotalRxErrors  uint64                    `gob:"totalRxErrors"`
	TotalTxErrors  uint64                    `gob:"totalTxErrors"`
	TotalRxDropped uint64                    `gob:"totalRxDropped"`
	TotalTxDropped uint64                    `gob:"totalTxDropped"`
}

// NetworkInterfaceMetrics represents metrics for a single network interface
type NetworkInterfaceMetrics struct {
	Name      string `gob:"name"`
	RxBytes   uint64 `gob:"rxBytes"`
	TxBytes   uint64 `gob:"txBytes"`
	RxPackets uint64 `gob:"rxPackets"`
	TxPackets uint64 `gob:"txPackets"`
	RxErrors  uint64 `gob:"rxErrors"`
	TxErrors  uint64 `gob:"txErrors"`
	RxDropped uint64 `gob:"rxDropped"`
	TxDropped uint64 `gob:"txDropped"`
	MTU       int    `gob:"mtu,omitempty"`
	Speed     int64  `gob:"speed,omitempty"` // Mbps
	IsUp      bool   `gob:"isUp"`
}

// ContainerMetrics represents container-specific metrics
type ContainerMetrics struct {
	ContainerID     string  `gob:"containerID,omitempty"`
	ContainerName   string  `gob:"containerName,omitempty"`
	Image           string  `gob:"image,omitempty"`
	Status          string  `gob:"status"`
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
	Uptime             time.Duration `gob:"uptime"`
	BootTime           time.Time     `gob:"bootTime"`
	Hostname           string        `gob:"hostname"`
	OSName             string        `gob:"osName"`
	OSVersion          string        `gob:"osVersion"`
	KernelVersion      string        `gob:"kernelVersion"`
	Platform           string        `gob:"platform"`
	Architecture       string        `gob:"architecture"`
	Temperature        float64       `gob:"temperature,omitempty"` // Celsius
	VirtualizationType string        `gob:"virtualizationType,omitempty"`
}

// ProcessMetrics represents process-level metrics
type ProcessMetrics struct {
	TotalProcesses    int `gob:"totalProcesses"`
	RunningProcesses  int `gob:"runningProcesses"`
	SleepingProcesses int `gob:"sleepingProcesses"`
	ZombieProcesses   int `gob:"zombieProcesses,omitempty"`
	StoppedProcesses  int `gob:"stoppedProcesses,omitempty"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(DeviceMetrics{})
	gob.Register(CPUMetrics{})
	gob.Register(MemoryMetrics{})
	gob.Register(DiskMetrics{})
	gob.Register(NetworkMetrics{})
	gob.Register(NetworkInterfaceMetrics{})
	gob.Register(ContainerMetrics{})
	gob.Register(SystemMetrics{})
	gob.Register(ProcessMetrics{})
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
