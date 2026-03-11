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
	CheckRequest     *UpdateCheckRequest     `json:"check_req,omitempty" cbor:"1,keyasint,omitempty"`
	ManifestResponse *UpdateManifestResponse `json:"manifest_resp,omitempty" cbor:"2,keyasint,omitempty"`
	StateRequest     *StateRequest           `json:"state_req,omitempty" cbor:"3,keyasint,omitempty"`
	StateResponse    *StateResponse          `json:"state_resp,omitempty" cbor:"4,keyasint,omitempty"`
}

// UpdateCheckRequest is sent by the device to the manager/cloud.
type UpdateCheckRequest struct {
	Header SystemHeader `json:"header" cbor:"1,keyasint"`
	State  SystemState  `json:"state" cbor:"2,keyasint"`
}

// UpdateManifestResponse is returned by the manager or pushed to the device.
type UpdateManifestResponse struct {
	Available bool           `json:"available" cbor:"1,keyasint,omitzero"`
	Manifest  UpdateManifest `json:"manifest" cbor:"2,keyasint,omitempty"`
}

type StateRequest struct {
	RequestID string `json:"request_id" cbor:"1,keyasint"`
}

type StateResponse struct {
	RequestID string       `json:"request_id" cbor:"1,keyasint"`
	Header    SystemHeader `json:"header" cbor:"2,keyasint"`
	State     SystemState  `json:"state" cbor:"3,keyasint"`
}

type SystemHeader struct {
	Architecture string `json:"architecture" cbor:"1,keyasint"`
	DeviceID     string `json:"device_id,omitempty" cbor:"2,keyasint,omitempty"`
}

type SystemState struct {
	InitVersion    string `json:"init_version" cbor:"1,keyasint"`
	RootfsVersion  string `json:"rootfs_version" cbor:"2,keyasint"`
	ModulesVersion string `json:"modules_version" cbor:"3,keyasint"`
	PendingAction  string `json:"pending_action,omitempty" cbor:"4,keyasint,omitempty"`
}

type UpdateManifest struct {
	Operations  []UpdateOperation `json:"operations" cbor:"1,keyasint,omitempty"`
	FinalAction string            `json:"final_action" cbor:"2,keyasint"`
}

type UpdateOperation struct {
	Component string `json:"component" cbor:"1,keyasint"`
	Version   string `json:"version" cbor:"2,keyasint"`
	URL       string `json:"url" cbor:"3,keyasint"`
	SHA256    string `json:"sha256" cbor:"4,keyasint"`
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
