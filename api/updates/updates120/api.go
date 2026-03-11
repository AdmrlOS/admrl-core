package updates120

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
	Available bool            `json:"available" cbor:"1,keyasint,omitzero"`
	Manifest  *UpdateManifest `json:"manifest" cbor:"2,keyasint,omitempty"`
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
	Board        string `json:"board" cbor:"2,keyasint"`
	Model        string `json:"model,omitempty" cbor:"3,keyasint,omitempty"`
	HardwareRev  string `json:"hardware_rev,omitempty" cbor:"4,keyasint,omitempty"`
	DeviceID     string `json:"device_id,omitempty" cbor:"5,keyasint,omitempty"`
}

type SystemState struct {
	InitVersion    string `json:"init_version" cbor:"1,keyasint"`
	RootfsVersion  string `json:"rootfs_version" cbor:"2,keyasint"`
	ModulesVersion string `json:"modules_version" cbor:"3,keyasint"`
	PendingAction  string `json:"pending_action,omitempty" cbor:"4,keyasint,omitempty"`
}

type UpdateManifest struct {
	TargetArch  string            `json:"target_arch" cbor:"1,keyasint"`
	TargetBoard string            `json:"target_board" cbor:"2,keyasint"`
	Operations  []UpdateOperation `json:"operations" cbor:"3,keyasint,omitempty"`
	FinalAction string            `json:"final_action" cbor:"4,keyasint"`
}

type UpdateOperation struct {
	Component string `json:"component" cbor:"1,keyasint"`
	Version   string `json:"version" cbor:"2,keyasint"`
	URL       string `json:"url" cbor:"3,keyasint"`
	SHA256    string `json:"sha256" cbor:"4,keyasint"`
}
