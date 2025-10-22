package device

import (
	"bytes"
	"encoding/gob"
)

const AdmiralDeviceProtocol = "/admiral/device/1.0.0"

// Control represents device-level control operations
type Control struct {
	Operation OperationType  `gob:"operation"`
	Options   map[string]any `gob:"options,omitempty"`
}

// OperationType defines the type of device operation
type OperationType string

const (
	OperationReboot   OperationType = "reboot"
	OperationShutdown OperationType = "shutdown"
	OperationUpdate   OperationType = "update"
)

func init() {
	// Register types with gob for serialization
	gob.Register(Control{})
	gob.Register(map[string]any{})
}

// Encode serializes the Control using gob encoding
func (c *Control) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeControl deserializes Control from gob encoding
func DecodeControl(data []byte) (*Control, error) {
	var control Control
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&control); err != nil {
		return nil, err
	}
	return &control, nil
}
