// Package imagedelta is the wire format of workload image layer deltas
// ("Data Saver").
//
// Before pulling a workload image, a device whose fleet has Data Saver on
// asks the backend, over NATS on backend.<deviceID>.imgdelta, for deltas that
// rebuild the target image's missing layers from an image it already has
// unpacked. A delta is a containers/tar-diff file: applied (tar-patch)
// against the base image's extracted files, it reproduces the target layer's
// uncompressed tar bit for bit. The device verifies the result against the
// layer's diff_id from the digest-pinned image config, so the backend is
// never trusted for integrity: a bad delta can only fail, and the device then
// pulls the layer normally.
//
// Deltas are computed by the backend on demand and cached. A layer whose
// delta is still being computed is reported as StatusPending; the device
// asks again after RetryAfterMs, up to its own deadline, then pulls whatever
// is not ready.
package imagedelta

// Version is the protocol version carried in every request.
const Version = 1

// Subject is the device-to-backend subject suffix: backend.<deviceID>.imgdelta.
const Subject = "imgdelta"

// Response codes for the whole request (Response.Code).
const (
	CodeDisabled   = "disabled"    // Data Saver off for this fleet or backend
	CodeDenied     = "denied"      // target or base not one this device may use
	CodeBusy       = "busy"        // over capacity; retry after RetryAfterMs
	CodeBadRequest = "bad_request" // malformed request
)

// Per-layer statuses (LayerResult.Status).
const (
	StatusReady   = "ready"   // URL is set; download and apply
	StatusPending = "pending" // being computed; ask again later
	StatusNone    = "none"    // no useful delta (failed, too large, or no base); pull normally
)

// Base is an image the device has fully unpacked and can use as a delta
// source.
type Base struct {
	// Ref is the image by digest, repository@sha256:<platform manifest digest>.
	Ref string `json:"ref" cbor:"1,keyasint"`
	// ChainID is the ChainID of the image's top layer, i.e. the extracted
	// filesystem the device will read delta sources from.
	ChainID string `json:"chainId" cbor:"2,keyasint"`
}

// Layer is a target layer the device does not have.
type Layer struct {
	// Digest is the compressed blob digest from the manifest.
	Digest string `json:"digest" cbor:"1,keyasint"`
	// DiffID is the uncompressed tar digest from the image config.
	DiffID string `json:"diffId" cbor:"2,keyasint"`
	// Size is the compressed blob size from the manifest.
	Size int64 `json:"size" cbor:"3,keyasint"`
}

// Applied reports the outcome of one delta the device tried.
type Applied struct {
	Digest      string `json:"digest" cbor:"1,keyasint"`      // target layer blob digest
	DeltaSHA256 string `json:"deltaSha256" cbor:"2,keyasint"` // LayerResult.SHA256 of the delta used
	OK          bool   `json:"ok" cbor:"3,keyasint"`          // rebuilt layer matched its diff_id
	Error       string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
	// BytesDownloaded is every delta byte received for this attempt, across
	// retries and resumes, whether or not the download or apply completed.
	// It is billed as registry fallback data.
	BytesDownloaded int64 `json:"bytesDownloaded,omitempty" cbor:"5,keyasint,omitempty"`
}

// Request asks for deltas, or (when Report is set) reports outcomes.
type Request struct {
	Version int `json:"v" cbor:"1,keyasint"`
	// Target is the image being pulled, repository@sha256:<platform manifest digest>.
	Target string `json:"target" cbor:"2,keyasint"`
	// Layers are the target layers the device is missing, in manifest order.
	Layers []Layer `json:"layers,omitempty" cbor:"3,keyasint,omitempty"`
	// Bases are candidate source images, most preferred (currently running) first.
	Bases []Base `json:"bases,omitempty" cbor:"4,keyasint,omitempty"`
	// Report, when non-empty, makes this an outcome report; Layers and Bases
	// are ignored and the response carries only a Code.
	Report []Applied `json:"report,omitempty" cbor:"5,keyasint,omitempty"`
	// ReportID identifies one outcome report (random, per report) so the
	// backend counts a retried report once.
	ReportID string `json:"reportId,omitempty" cbor:"6,keyasint,omitempty"`
}

// LayerResult is the backend's answer for one requested layer.
type LayerResult struct {
	Digest string `json:"digest" cbor:"1,keyasint"`
	Status string `json:"status" cbor:"2,keyasint"`
	// BaseChainID is the Base.ChainID the delta must be applied against.
	BaseChainID string `json:"baseChainId,omitempty" cbor:"3,keyasint,omitempty"`
	// URL is a short-lived HTTPS download URL for the delta file.
	URL string `json:"url,omitempty" cbor:"4,keyasint,omitempty"`
	// Size and SHA256 (lowercase hex) describe the delta file.
	Size   int64  `json:"size,omitempty" cbor:"5,keyasint,omitempty"`
	SHA256 string `json:"sha256,omitempty" cbor:"6,keyasint,omitempty"`
}

// Response is the reply to a Request.
type Response struct {
	Code         string        `json:"code,omitempty" cbor:"1,keyasint,omitempty"`
	Error        string        `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
	RetryAfterMs int           `json:"retryAfterMs,omitempty" cbor:"3,keyasint,omitempty"`
	Layers       []LayerResult `json:"layers,omitempty" cbor:"4,keyasint,omitempty"`
}
