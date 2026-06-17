package airdetect

import "time"

// VisitorSession represents a compiled high-density spatial human cluster observation.
// It is fully serialized for low-level network transfers with both JSON and CBOR tags.
type VisitorSession struct {
	VisitorID        string     `json:"visitor_id,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	FirstSeen        time.Time  `json:"first_seen,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	LastSeen         *time.Time `json:"last_seen,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	SmoothedRSSI     float64    `json:"smoothed_rssi,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	ProximityBucket  string     `json:"proximity_bucket,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	EcosystemSignals []string   `json:"ecosystem_signals,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	Confidence       float64    `json:"confidence,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	DeviceCount      int        `json:"associated_device_count,omitempty" cbor:"8,keyasint,omitempty,omitzero"`

	// DwellTimeSeconds is an optional telemetry property calculated and populated
	// explicitly on departure transition events for easy analytics indexing.
	DwellTimeSeconds *float64 `json:"dwell_time_seconds,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	Delete           bool     `json:"delete,omitempty" cbor:"10,keyasint,omitempty,omitzero"`

	Heartbeat *time.Time `json:"heartbeat,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
}
