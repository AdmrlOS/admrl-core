package metrics

import (
	"time"
)

// DeviceMetrics represents comprehensive system metrics from a device
type DeviceMetrics struct {
	Timestamp time.Time         `json:"timestamp" cbor:"1,keyasint,omitempty"`
	DeviceID  string            `json:"deviceId" cbor:"2,keyasint,omitempty"`
	CPU       *CPUMetrics       `json:"cpu,omitempty" cbor:"3,keyasint,omitempty"`
	Memory    *MemoryMetrics    `json:"memory,omitempty" cbor:"4,keyasint,omitempty"`
	Disk      []DiskMetrics     `json:"disk,omitempty" cbor:"5,keyasint,omitempty"`
	Network   *NetworkMetrics   `json:"network,omitempty" cbor:"6,keyasint,omitempty"`
	Container *ContainerMetrics `json:"container,omitempty" cbor:"7,keyasint,omitempty"`
	System    *SystemMetrics    `json:"system,omitempty" cbor:"8,keyasint,omitempty"`
	Processes *ProcessMetrics   `json:"processes,omitempty" cbor:"9,keyasint,omitempty"`
	Bluetooth *BluetoothMetrics `json:"bluetooth,omitempty" cbor:"10,keyasint,omitempty"`
	Battery   *BatteryMetrics   `json:"battery,omitempty" cbor:"11,keyasint,omitempty"`
	GPUs      []GPUMetrics      `json:"gpus,omitempty" cbor:"12,keyasint,omitempty"`
}

// GPUMetrics represents telemetry for one GPU. Name is the product name only;
// UUID and serial are deliberately never reported. Integrated marks a SoC GPU
// (Jetson nvgpu) that has no dedicated VRAM: MemoryTotalBytes is then the
// system RAM it shares, and power is not reported (no GPU-only rail).
type GPUMetrics struct {
	Index              int     `json:"index" cbor:"1,keyasint,omitzero"`
	Name               string  `json:"name,omitempty" cbor:"2,keyasint,omitempty"`
	TemperatureCelsius float64 `json:"temperatureCelsius" cbor:"3,keyasint,omitzero"`
	PowerWatts         float64 `json:"powerWatts" cbor:"4,keyasint,omitzero"`
	PowerLimitWatts    float64 `json:"powerLimitWatts" cbor:"5,keyasint,omitzero"`
	MemoryUsedBytes    uint64  `json:"memoryUsedBytes" cbor:"6,keyasint,omitzero"`
	MemoryTotalBytes   uint64  `json:"memoryTotalBytes" cbor:"7,keyasint,omitzero"`
	UtilizationPercent float64 `json:"utilizationPercent" cbor:"8,keyasint,omitzero"`
	Integrated         bool    `json:"integrated,omitempty" cbor:"9,keyasint,omitempty"`
}

// BatteryMetrics represents device battery status telemetry
type BatteryMetrics struct {
	Capacity int     `json:"capacity" cbor:"1,keyasint,omitzero"`
	Status   int     `json:"status" cbor:"2,keyasint,omitzero"` // -1: Discharging, 0: Idle/Full, 1: Charging
	Voltage  float64 `json:"voltage" cbor:"3,keyasint,omitzero"`
	Current  float64 `json:"current" cbor:"4,keyasint,omitzero"`
}

// BluetoothMetrics represents BLE presence and telemetry data
type BluetoothMetrics struct {
	PeakRSSI           float64 `json:"peakRssi" cbor:"1,keyasint,omitzero"`
	RoomBoundary       float64 `json:"roomBoundary" cbor:"2,keyasint,omitzero"`
	CloseCount         int     `json:"closeCount" cbor:"3,keyasint,omitzero"`
	FarCount           int     `json:"farCount" cbor:"4,keyasint,omitzero"`
	AppleEcosystem     int     `json:"appleEcosystem" cbor:"5,keyasint,omitzero"`
	GenericCount       int     `json:"genericCount" cbor:"6,keyasint,omitzero"`
	EstimatedHumanLoad int     `json:"estimatedHumanLoad,omitempty" cbor:"7,keyasint,omitempty"`

	// AdvertsPerMin is raw scan-callback invocations per minute, counted before the noise-floor filter.
	AdvertsPerMin float64 `json:"advertsPerMin,omitempty" cbor:"8,keyasint,omitempty"`
	// DevicesPerWindow is the mean number of unique addresses seen per scan window.
	DevicesPerWindow float64 `json:"devicesPerWindow,omitempty" cbor:"9,keyasint,omitempty"`
	// SamplesPerDevice is the mean per-device sample count per scan window.
	SamplesPerDevice float64 `json:"samplesPerDevice,omitempty" cbor:"10,keyasint,omitempty"`
	// ScanFailures is the number of scan errors since boot (monotonic).
	ScanFailures int `json:"scanFailures,omitempty" cbor:"11,keyasint,omitempty"`
	// ScanResets is the number of heavy BLE driver resets since boot (monotonic).
	ScanResets int `json:"scanResets,omitempty" cbor:"12,keyasint,omitempty"`
	// Handoffs is the number of MAC-rotation identity stitches since boot (monotonic).
	Handoffs int `json:"handoffs,omitempty" cbor:"13,keyasint,omitempty"`
	// FixturesKnown is the current number of known fixtures.
	FixturesKnown int `json:"fixturesKnown,omitempty" cbor:"14,keyasint,omitempty"`
	// ActiveDevices is the number of tracked devices that have not timed out.
	ActiveDevices int `json:"activeDevices,omitempty" cbor:"15,keyasint,omitempty"`
}

// CPUMetrics represents CPU usage statistics
type CPUMetrics struct {
	UsagePercent    float64   `json:"usagePercent" cbor:"1,keyasint,omitzero"`
	CoreCount       int       `json:"coreCount" cbor:"2,keyasint,omitzero"`
	PerCoreUsage    []float64 `json:"perCoreUsage,omitempty" cbor:"3,keyasint,omitempty"`
	LoadAverage1    float64   `json:"loadAverage1" cbor:"4,keyasint,omitzero"`
	LoadAverage5    float64   `json:"loadAverage5" cbor:"5,keyasint,omitzero"`
	LoadAverage15   float64   `json:"loadAverage15" cbor:"6,keyasint,omitzero"`
	ContextSwitches int64     `json:"contextSwitches" cbor:"7,keyasint,omitzero"`
	Interrupts      int64     `json:"interrupts" cbor:"8,keyasint,omitzero"`
}

// MemoryMetrics represents memory usage statistics
type MemoryMetrics struct {
	TotalBytes     uint64  `json:"totalBytes" cbor:"1,keyasint,omitzero"`
	UsedBytes      uint64  `json:"usedBytes" cbor:"2,keyasint,omitzero"`
	FreeBytes      uint64  `json:"freeBytes" cbor:"3,keyasint,omitzero"`
	AvailableBytes uint64  `json:"availableBytes" cbor:"4,keyasint,omitzero"`
	UsagePercent   float64 `json:"usagePercent" cbor:"5,keyasint,omitzero"`
	SwapTotalBytes uint64  `json:"swapTotalBytes" cbor:"6,keyasint,omitzero"`
	SwapUsedBytes  uint64  `json:"swapUsedBytes" cbor:"7,keyasint,omitzero"`
	SwapFreeBytes  uint64  `json:"swapFreeBytes" cbor:"8,keyasint,omitzero"`
	BufferedBytes  uint64  `json:"bufferedBytes" cbor:"9,keyasint,omitzero"`
	CachedBytes    uint64  `json:"cachedBytes" cbor:"10,keyasint,omitzero"`
}

// DiskMetrics represents disk usage statistics for a mount point
type DiskMetrics struct {
	Device       string        `json:"device" cbor:"1,keyasint,omitempty"`
	MountPoint   string        `json:"mountPoint" cbor:"2,keyasint,omitempty"`
	FSType       string        `json:"fsType" cbor:"3,keyasint,omitempty"`
	TotalBytes   uint64        `json:"totalBytes" cbor:"4,keyasint,omitzero"`
	UsedBytes    uint64        `json:"usedBytes" cbor:"5,keyasint,omitzero"`
	FreeBytes    uint64        `json:"freeBytes" cbor:"6,keyasint,omitzero"`
	UsagePercent float64       `json:"usagePercent" cbor:"7,keyasint,omitzero"`
	InodesTotal  uint64        `json:"inodesTotal" cbor:"8,keyasint,omitzero"`
	InodesUsed   uint64        `json:"inodesUsed" cbor:"9,keyasint,omitzero"`
	InodesFree   uint64        `json:"inodesFree" cbor:"10,keyasint,omitzero"`
	ReadBytes    uint64        `json:"readBytes" cbor:"11,keyasint,omitzero"`
	WriteBytes   uint64        `json:"writeBytes" cbor:"12,keyasint,omitzero"`
	ReadOps      uint64        `json:"readOps" cbor:"13,keyasint,omitzero"`
	WriteOps     uint64        `json:"writeOps" cbor:"14,keyasint,omitzero"`
	SmartMetrics *SmartMetrics `json:"smart,omitempty" cbor:"15,keyasint,omitempty"`
}

// SmartMetrics represents key hardware health parameters extracted natively or via smartctl
type SmartMetrics struct {
	TemperatureCelsius int64 `json:"temperature" cbor:"1,keyasint,omitzero"`
	PowerOnHours       int64 `json:"powerOnHours" cbor:"2,keyasint,omitzero"`
	PowerCycles        int64 `json:"powerCycles" cbor:"3,keyasint,omitzero"`
	UnsafeShutdowns    int64 `json:"unsafeShutdowns" cbor:"4,keyasint,omitzero"`
	CriticalWarning    int64 `json:"criticalWarning" cbor:"5,keyasint,omitzero"`    // 0 = Good, >0 = Failing/Hot
	ReallocatedSectors int64 `json:"reallocatedSectors" cbor:"6,keyasint,omitzero"` // Failing sectors (or NVMe Media Errors)
	PercentageUsed     int64 `json:"percentageUsed" cbor:"7,keyasint,omitzero"`     // SSD Wearout % (0-100)
	Passed             bool  `json:"passed" cbor:"8,keyasint,omitzero"`             // Overall health self-assessment
}

// NetworkMetrics represents network usage statistics
type NetworkMetrics struct {
	Interfaces      []NetworkInterfaceMetrics `json:"interfaces,omitempty" cbor:"1,keyasint,omitempty"`
	TotalRxBytes    uint64                    `json:"totalRxBytes" cbor:"2,keyasint,omitzero"`
	TotalTxBytes    uint64                    `json:"totalTxBytes" cbor:"3,keyasint,omitzero"`
	TotalRxPackets  uint64                    `json:"totalRxPackets" cbor:"4,keyasint,omitzero"`
	TotalTxPackets  uint64                    `json:"totalTxPackets" cbor:"5,keyasint,omitzero"`
	TotalRxErrors   uint64                    `json:"totalRxErrors" cbor:"6,keyasint,omitzero"`
	TotalTxErrors   uint64                    `json:"totalTxErrors" cbor:"7,keyasint,omitzero"`
	TotalRxDropped  uint64                    `json:"totalRxDropped" cbor:"8,keyasint,omitzero"`
	TotalTxDropped  uint64                    `json:"totalTxDropped" cbor:"9,keyasint,omitzero"`
	ConnectionState bool                      `json:"connectionState" cbor:"10,keyasint,omitzero"`
}

// NetworkInterfaceMetrics represents metrics for a single network interface
type NetworkInterfaceMetrics struct {
	MAC          string `json:"mac" cbor:"1,keyasint,omitempty"`
	RxBytes      uint64 `json:"rxBytes" cbor:"2,keyasint,omitzero"`
	TxBytes      uint64 `json:"txBytes" cbor:"3,keyasint,omitzero"`
	RxPackets    uint64 `json:"rxPackets" cbor:"4,keyasint,omitzero"`
	TxPackets    uint64 `json:"txPackets" cbor:"5,keyasint,omitzero"`
	RxErrors     uint64 `json:"rxErrors" cbor:"6,keyasint,omitzero"`
	TxErrors     uint64 `json:"txErrors" cbor:"7,keyasint,omitzero"`
	RxDropped    uint64 `json:"rxDropped" cbor:"8,keyasint,omitzero"`
	TxDropped    uint64 `json:"txDropped" cbor:"9,keyasint,omitzero"`
	MTU          int    `json:"mtu" cbor:"10,keyasint,omitzero"`
	Speed        int64  `json:"speed" cbor:"11,keyasint,omitzero"`
	IsUp         bool   `json:"isUp" cbor:"12,keyasint,omitzero"`
	LinkQuality  int    `json:"linkQuality" cbor:"13,keyasint,omitzero"`
	SignalLevel  int    `json:"signalLevel" cbor:"14,keyasint,omitzero"`
	NoiseLevel   int    `json:"noiseLevel" cbor:"15,keyasint,omitzero"`
	TxRetry      int    `json:"txRetry" cbor:"16,keyasint,omitzero"`
	MissedBeacon int    `json:"missedBeacon" cbor:"17,keyasint,omitzero"`
}

// ContainerMetrics represents container-specific metrics
type ContainerMetrics struct {
	ContainerID     string  `json:"containerId" cbor:"1,keyasint,omitempty"`
	ContainerName   string  `json:"containerName" cbor:"2,keyasint,omitempty"`
	Image           string  `json:"image" cbor:"3,keyasint,omitempty"`
	Status          string  `json:"status" cbor:"4,keyasint,omitempty"`
	CPUPercent      float64 `json:"cpuPercent" cbor:"5,keyasint,omitzero"`
	MemoryUsed      uint64  `json:"memoryUsed" cbor:"6,keyasint,omitzero"`
	MemoryLimit     uint64  `json:"memoryLimit" cbor:"7,keyasint,omitzero"`
	MemoryPercent   float64 `json:"memoryPercent" cbor:"8,keyasint,omitzero"`
	NetworkRxBytes  uint64  `json:"networkRxBytes" cbor:"9,keyasint,omitzero"`
	NetworkTxBytes  uint64  `json:"networkTxBytes" cbor:"10,keyasint,omitzero"`
	BlockReadBytes  uint64  `json:"blockReadBytes" cbor:"11,keyasint,omitzero"`
	BlockWriteBytes uint64  `json:"blockWriteBytes" cbor:"12,keyasint,omitzero"`
	PIDs            int     `json:"pids" cbor:"13,keyasint,omitzero"`
}

// SystemMetrics represents general system metrics
type SystemMetrics struct {
	Uptime       time.Duration      `json:"uptime" cbor:"1,keyasint,omitzero"`
	BootTime     time.Time          `json:"bootTime" cbor:"2,keyasint,omitzero"`
	Temperature  float64            `json:"temperature" cbor:"3,keyasint,omitzero"`
	Temperatures map[string]float64 `json:"temperatures" cbor:"4,keyasint,omitempty"`
}

// ProcessMetrics represents process-level metrics
type ProcessMetrics struct {
	TotalProcesses    int `json:"totalProcesses" cbor:"1,keyasint,omitzero"`
	RunningProcesses  int `json:"runningProcesses" cbor:"2,keyasint,omitzero"`
	SleepingProcesses int `json:"sleepingProcesses" cbor:"3,keyasint,omitzero"`
	ZombieProcesses   int `json:"zombieProcesses" cbor:"4,keyasint,omitzero"`
	StoppedProcesses  int `json:"stoppedProcesses" cbor:"5,keyasint,omitzero"`
}
