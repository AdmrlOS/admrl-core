// Package imageproxy is the wire format of the HTTP-over-NATS registry proxy.
//
// A device that cannot reach its registry directly (for example a cloud
// region blocked from its network) sends each registry HTTP request to the
// backend as a NATS request on backend.<deviceID>.imgproxy. The backend
// checks that the request is one the device is entitled to make, performs it,
// and returns at most one chunk of the response body. Large bodies are
// fetched as a series of independent byte-range requests, so every request is
// stateless and any backend replica can serve any chunk.
package imageproxy

// Version is the protocol version carried in every request.
const Version = 1

// MaxChunk is the largest body slice carried in one message. It leaves room
// under NATS's default 1 MiB max payload for headers and CBOR framing.
const MaxChunk = 512 * 1024

// Error codes returned in Response.Code.
const (
	CodeDisabled    = "disabled"    // proxy turned off on the backend
	CodeDenied      = "denied"      // request is not one this device may make
	CodeBusy        = "busy"        // over capacity; retry after backoff
	CodeUpstream    = "upstream"    // the upstream request failed
	CodeUnsupported = "unsupported" // upstream cannot serve the byte range
	CodeBadRequest  = "bad_request"
)

// Request is one proxied HTTP request.
type Request struct {
	Version int                 `json:"v" cbor:"1,keyasint"`
	Method  string              `json:"method" cbor:"2,keyasint"`
	URL     string              `json:"url" cbor:"3,keyasint"`
	Header  map[string][]string `json:"header,omitempty" cbor:"4,keyasint,omitempty"`
	Body    []byte              `json:"body,omitempty" cbor:"5,keyasint,omitempty"`

	// Start and Length select the slice of the response body to return.
	// Length 0 means "the first MaxChunk bytes". Length is clamped to
	// MaxChunk by the backend.
	Start  int64 `json:"start,omitempty" cbor:"6,keyasint,omitempty"`
	Length int64 `json:"length,omitempty" cbor:"7,keyasint,omitempty"`
}

// Response is the reply to a Request.
type Response struct {
	Status int                 `json:"status,omitempty" cbor:"1,keyasint,omitempty"`
	Header map[string][]string `json:"header,omitempty" cbor:"2,keyasint,omitempty"`
	Body   []byte              `json:"body,omitempty" cbor:"3,keyasint,omitempty"`

	// Offset is the position of Body within the full response body.
	Offset int64 `json:"offset,omitempty" cbor:"4,keyasint,omitempty"`
	// Total is the full body size, or -1 when unknown.
	Total int64 `json:"total" cbor:"5,keyasint"`

	// Code and Error are set when the proxy refused or failed the request
	// (Status is then 0).
	Code  string `json:"code,omitempty" cbor:"6,keyasint,omitempty"`
	Error string `json:"error,omitempty" cbor:"7,keyasint,omitempty"`
	// RetryAfterMs accompanies CodeBusy.
	RetryAfterMs int `json:"retryAfterMs,omitempty" cbor:"8,keyasint,omitempty"`
}
