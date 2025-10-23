package logs

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralLogsProtocol = "/admiral/logs/1.0.0"

// DeviceLogs represents a collection of log entries from a device
type DeviceLogs struct {
	Source  string // e.g., "syslog", "application", "container"
	Entries []LogEntry
}

// LogEntry represents a single log line with metadata
type LogEntry struct {
	Timestamp time.Time
	Message   string
	Level     string   // e.g., "INFO", "ERROR", "DEBUG", "WARN"
	Source    string   // specific source within device
	PID       int      // process ID if available
	Tags      []string // optional tags for categorization
}

func init() {
	// Register types with gob for serialization
	gob.Register(DeviceLogs{})
	gob.Register(LogEntry{})
	gob.Register([]LogEntry{})
	gob.Register([]string{})
}

// Encode serializes the DeviceLogs using gob encoding
func (l *DeviceLogs) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(l); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeDeviceLogs deserializes DeviceLogs from gob encoding
func DecodeDeviceLogs(data []byte) (*DeviceLogs, error) {
	var logs DeviceLogs
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&logs); err != nil {
		return nil, err
	}
	return &logs, nil
}
