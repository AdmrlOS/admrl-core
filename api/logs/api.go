package logs

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralLogsProtocol = "/admiral/logs/1.0.0"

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
