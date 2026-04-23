package logs

import (
	"time"
)

// DeviceLogs represents a collection of log entries from a device
type DeviceLogs struct {
	Source  string     `json:"source" cbor:"0,keyasint"`
	Entries []LogEntry `json:"entries" cbor:"1,keyasint"`
}

// LogEntry represents a single log line with metadata
type LogEntry struct {
	Timestamp time.Time `json:"timestamp" cbor:"0,keyasint"`
	Message   string    `json:"message" cbor:"1,keyasint"`
	Level     string    `json:"level" cbor:"2,keyasint,omitempty"`
	Source    string    `json:"source" cbor:"3,keyasint,omitempty"`
	PID       int       `json:"pid" cbor:"4,keyasint,omitzero"`
	Tags      []string  `json:"tags,omitempty" cbor:"5,keyasint,omitempty"`
}
