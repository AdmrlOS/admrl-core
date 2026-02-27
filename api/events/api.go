package events

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralEventsProtocol = "/admiral/events/1.0.0"

// DeviceEvents represents a collection of telemetry events from a device
type DeviceEvents struct {
	Source string               `json:"source" cbor:"source"` // e.g., "syslog", "application", "container"
	Events []TelemetryEventData `json:"events" cbor:"events"`
}

// TelemetryEvent represents the type of telemetry event.
type TelemetryEvent string

// TelemetryEventData is a structured telemetry event.
type TelemetryEventData struct {
	Timestamp time.Time      `json:"timestamp" cbor:"timestamp"`
	Event     TelemetryEvent `json:"event" cbor:"event"`
	Data      []string       `json:"data" cbor:"data"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(DeviceEvents{})
	gob.Register(TelemetryEventData{})
	gob.Register([]TelemetryEventData{})
	gob.Register(TelemetryEvent(""))
	gob.Register([]string{})
}

// Encode serializes the DeviceEvents using gob encoding
func (e *DeviceEvents) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeDeviceEvents deserializes DeviceEvents from gob encoding
func DecodeDeviceEvents(data []byte) (*DeviceEvents, error) {
	var events DeviceEvents
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&events); err != nil {
		return nil, err
	}
	return &events, nil
}
