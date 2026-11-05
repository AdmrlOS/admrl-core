package updates

import "fmt"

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
	DeviceID     string `json:"device_id,omitempty" cbor:"2,keyasint,omitempty"`
	Board        string `json:"board" cbor:"3,keyasint"`
	Model        string `json:"model,omitempty" cbor:"4,keyasint,omitempty"`
	HardwareRev  string `json:"hardware_rev,omitempty" cbor:"5,keyasint,omitempty"`
	Target       string `json:"target,omitempty" cbor:"6,keyasint,omitempty"`
	TargetAware  bool   `json:"target_aware,omitempty" cbor:"7,keyasint,omitempty"`
	// BoardID/BoardRevision are the effective board: the booted device tree's
	// admiral,board-id/revision, else /app/board.json, else empty. Board
	// above (DT model / DMI) is unchanged.
	BoardID       string `json:"board_id,omitempty" cbor:"8,keyasint,omitempty"`
	BoardRevision uint32 `json:"board_revision,omitempty" cbor:"9,keyasint,omitempty"`
}

type SystemState struct {
	InitVersion    string            `json:"init_version" cbor:"1,keyasint"`
	RootfsVersion  string            `json:"rootfs_version" cbor:"2,keyasint"`
	ModulesVersion string            `json:"modules_version" cbor:"3,keyasint"`
	PendingAction  string            `json:"pending_action,omitempty" cbor:"4,keyasint,omitempty"`
	// Layers maps active-slot image_base names to dm-verity root hashes.
	Layers         map[string]string `json:"layers,omitempty" cbor:"5,keyasint,omitempty"`

	// SlotManifestSHA256 is the sha256 of the exact signed manifest bytes of the
	// slot the device is booted from. Empty for slots installed before the agent
	// recorded it. Layers cannot see kernel/initramfs/DTB/boot.scr-only changes.
	SlotManifestSHA256 string `json:"slot_manifest_sha256,omitempty" cbor:"6,keyasint,omitempty"`
}

type UpdateManifest struct {
	Operations  []UpdateOperation `json:"operations" cbor:"1,keyasint,omitempty"`
	FinalAction string            `json:"final_action" cbor:"2,keyasint"`
	TargetArch  string            `json:"target_arch" cbor:"3,keyasint"`
	TargetBoard string            `json:"target_board" cbor:"4,keyasint"`
	Target      string            `json:"target,omitempty" cbor:"5,keyasint,omitempty"`
}

type UpdateFile struct {
	Path   string        `json:"path" cbor:"1,keyasint"`
	URL    string        `json:"url" cbor:"2,keyasint"`
	SHA256 string        `json:"sha256" cbor:"3,keyasint"`
	Verity *VerityTarget `json:"verity,omitempty" cbor:"4,keyasint,omitempty"`
	// Deltas are optional binary patches producing this file from an older
	// version of it. The device uses one only when its active slot holds the
	// exact base; otherwise, or on any failure, it downloads URL in full.
	Deltas []FileDelta `json:"deltas,omitempty" cbor:"5,keyasint,omitempty" bson:"deltas,omitempty"`
}

// FileDelta is a zstd --patch-from patch from BaseSHA256 to the enclosing
// UpdateFile's SHA256. Signature is a DER CMS signature over
// DeltaStatement(...), made by the release builder's verity signing key.
type FileDelta struct {
	BaseSHA256 string `json:"base_sha256" cbor:"1,keyasint" bson:"base_sha256"`
	URL        string `json:"url" cbor:"2,keyasint" bson:"url"`
	SHA256     string `json:"sha256" cbor:"3,keyasint" bson:"sha256"`
	Size       int64  `json:"size" cbor:"4,keyasint" bson:"size"`
	TargetSize int64  `json:"target_size" cbor:"5,keyasint" bson:"target_size"`
	Signature  []byte `json:"signature" cbor:"6,keyasint" bson:"signature"`
}

// DeltaStatement is the exact byte string a FileDelta signature covers. It
// binds the patch to its base, its output and the slot path it is for.
func DeltaStatement(path, baseSHA256, targetSHA256 string, targetSize int64, patchSHA256 string, patchSize int64) []byte {
	return []byte(fmt.Sprintf("admiral-delta/v1\npath=%s\nbase=%s\ntarget=%s\ntarget_size=%d\npatch=%s\npatch_size=%d\n",
		path, baseSHA256, targetSHA256, targetSize, patchSHA256, patchSize))
}

type VerityTarget struct {
	ImageBase string `json:"image_base" cbor:"1,keyasint"`
	RootHash  string `json:"root_hash" cbor:"2,keyasint"`
	DataSize  int64  `json:"data_size" cbor:"3,keyasint"`
}

type UpdateOperation struct {
	Component string            `json:"component" cbor:"1,keyasint"`
	Version   string            `json:"version" cbor:"2,keyasint"`
	URL       string            `json:"url,omitempty" cbor:"3,keyasint,omitempty"`
	SHA256    string            `json:"sha256,omitempty" cbor:"4,keyasint,omitempty"`
	Force     bool              `json:"force,omitempty" cbor:"5,keyasint,omitempty"`
	Requires  map[string]string `json:"requires,omitempty" cbor:"6,keyasint,omitempty"`
	Files     []UpdateFile      `json:"files,omitempty" cbor:"7,keyasint,omitempty"`

	// SlotManifestSHA256 is the sha256 of the signed manifest Files came from;
	// the device records it with the installed slot and reports it back.
	SlotManifestSHA256 string `json:"slot_manifest_sha256,omitempty" cbor:"8,keyasint,omitempty"`
	// RootfsLayerVersion is the version carried by the manifest's rootfs layer
	// (the installed rootfs VERSION_ID), which differs from Version when a
	// composed slot reuses a base rootfs. Trial judgement compares against it.
	RootfsLayerVersion string `json:"rootfs_layer_version,omitempty" cbor:"9,keyasint,omitempty"`
	// CompressedURL, when set, is a zstd-compressed copy of URL. SHA256 still
	// covers the decompressed bytes. Agents that do not know it ignore it and
	// download URL.
	CompressedURL string `json:"compressed_url,omitempty" cbor:"10,keyasint,omitempty"`
	// Deltas are optional zstd --patch-from patches producing the binary at
	// URL from an older binary (initram only). The device uses one only when
	// it holds the exact base; otherwise, or on any failure, it downloads as
	// before. Signature is unused: the patch SHA256 and the output SHA256 are
	// both checked. Agents that do not know the field ignore it.
	Deltas []FileDelta `json:"deltas,omitempty" cbor:"11,keyasint,omitempty"`
}
