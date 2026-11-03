package events

import (
	"bytes"
	"encoding/gob"
	"time"
)

const AdmiralEventsProtocol = "/admiral/events/1.0.0"

// DeviceEvents represents a collection of telemetry events from a device
type DeviceEvents struct {
	Source string               `json:"source" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "syslog", "application", "container"
	Events []TelemetryEventData `json:"events" cbor:"2,keyasint,omitempty,omitzero"`
}

// TelemetryEvent represents the type of telemetry event.
type TelemetryEvent string

// TelemetryEventData is a structured telemetry event.
type TelemetryEventData struct {
	Timestamp time.Time      `json:"timestamp" cbor:"1,keyasint,omitempty,omitzero"`
	Event     TelemetryEvent `json:"event" cbor:"2,keyasint,omitempty,omitzero"`
	Data      []string       `json:"data" cbor:"3,keyasint,omitempty,omitzero"`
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

// Workload set events for multi-service sets, emitted as TelemetryEventData.Event.
const (
	// WorkloadSetReady: every service that should run is running (and healthy
	// where it has a healthcheck).
	WorkloadSetReady TelemetryEvent = "WorkloadSetReady"
	// WorkloadSetDegraded: a service is down without restart backoff and
	// nothing is crashing.
	WorkloadSetDegraded TelemetryEvent = "WorkloadSetDegraded"
)
