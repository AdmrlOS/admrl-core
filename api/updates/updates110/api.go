package updates110

import (
	"bytes"
	"encoding/gob"
)

const (
	// AdmiralUpdatesProtocol is used by the Device to request updates (Pull).
	AdmiralUpdatesProtocol = "/admiral/updates/1.1.0"
	// AdmiralUpdatesPushProtocol is used by the Server to trigger updates on the Device (Push).
	AdmiralUpdatesPushProtocol = "/admiral/updates/push/1.1.0"
)

// Message is the top-level envelope for all update protocol interactions.
type Message struct {
	CheckRequest     *UpdateCheckRequest     `json:"check_req,omitempty" cbor:"check_req,omitempty"`
	ManifestResponse *UpdateManifestResponse `json:"manifest_resp,omitempty" cbor:"manifest_resp,omitempty"`
	StateRequest     *StateRequest           `json:"state_req,omitempty" cbor:"state_req,omitempty"`
	StateResponse    *StateResponse          `json:"state_resp,omitempty" cbor:"state_resp,omitempty"`
}

// UpdateCheckRequest is sent by the device to the manager/cloud.
type UpdateCheckRequest struct {
	Header SystemHeader `json:"header" cbor:"header"`
	State  SystemState  `json:"state" cbor:"state"`
}

// UpdateManifestResponse is returned by the manager or pushed to the device.
type UpdateManifestResponse struct {
	Available bool           `json:"available" cbor:"available"`
	Manifest  UpdateManifest `json:"manifest" cbor:"manifest"`
}

type StateRequest struct {
	RequestID string `json:"request_id" cbor:"request_id"`
}

type StateResponse struct {
	RequestID string       `json:"request_id" cbor:"request_id"`
	Header    SystemHeader `json:"header" cbor:"header"`
	State     SystemState  `json:"state" cbor:"state"`
}

type SystemHeader struct {
	Architecture string `json:"architecture" cbor:"architecture"` // e.g. "amd64", "arm64"
	DeviceID     string `json:"device_id" cbor:"device_id"`       // Optional, usually inferred from P2P Stream PeerID
}

type SystemState struct {
	InitVersion    string `json:"init_version" cbor:"init_version"`
	RootfsVersion  string `json:"rootfs_version" cbor:"rootfs_version"`
	ModulesVersion string `json:"modules_version" cbor:"modules_version"`
	PendingAction  string `json:"pending_action" cbor:"pending_action"`
}

type UpdateManifest struct {
	Operations  []UpdateOperation `json:"operations" cbor:"operations"`
	FinalAction string            `json:"final_action" cbor:"final_action"` // "reboot", "restart_init", "none"
}

type UpdateOperation struct {
	Component string `json:"component" cbor:"component"` // "init", "rootfs"
	Version   string `json:"version" cbor:"version"`
	URL       string `json:"url" cbor:"url"`
	SHA256    string `json:"sha256" cbor:"sha256"`
}

func init() {
	gob.Register(Message{})
	gob.Register(StateRequest{})
	gob.Register(StateResponse{})
	gob.Register(UpdateCheckRequest{})
	gob.Register(UpdateManifestResponse{})
	gob.Register(SystemHeader{})
	gob.Register(SystemState{})
	gob.Register(UpdateManifest{})
	gob.Register(UpdateOperation{})
	gob.Register([]UpdateOperation{})
}

// Encode serializes the Message envelope.
func (m *Message) Encode() ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeMessage deserializes data into a Message envelope.
func DecodeMessage(data []byte) (*Message, error) {
	var msg Message
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// Encode serializes the UpdateCheckRequest (Legacy or Direct use).
func (m *UpdateCheckRequest) Encode() ([]byte, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeResponse deserializes data into an UpdateManifestResponse (Legacy or Direct use).
func DecodeResponse(data []byte) (*UpdateManifestResponse, error) {
	var msg UpdateManifestResponse
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}
