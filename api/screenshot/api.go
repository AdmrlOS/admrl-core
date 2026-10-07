// Package screenshot defines the wire contract for screenshots v2: a
// chunked, JetStream-captured screenshot transfer from device to backend.
//
// Subjects:
//
//	cmd.<id>.device.screenshot.v2                request CaptureRequest, reply CaptureAck
//	edge.<id>.screenshot.<shotID>.<seq>          raw chunk bytes, seq zero-padded to 6 digits
//	edge.<id>.screenshot.<shotID>.done           CaptureDone
//
// Payloads are CBOR with integer keys (struct tags only; this module has no
// CBOR dependency) and JSON with camelCase keys.
package screenshot

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Subject formats.
const (
	// SubjectRequestFmt is the request subject; arg: device ID.
	SubjectRequestFmt = "cmd.%s.device.screenshot.v2"
	// SubjectChunkFmt is a chunk subject; args: device ID, shot ID, seq (%06d).
	SubjectChunkFmt = "edge.%s.screenshot.%s.%06d"
	// SubjectDoneFmt is the completion subject; args: device ID, shot ID.
	SubjectDoneFmt = "edge.%s.screenshot.%s.done"
	// SubjectIngestFilter matches every screenshot ingest subject.
	SubjectIngestFilter = "edge.*.screenshot.>"

	// DoneToken is the final subject token of the completion message.
	DoneToken = "done"
)

// Ack statuses (CaptureAck.Status).
const (
	AckAccepted    = "accepted"
	AckBusy        = "busy"
	AckDisabled    = "disabled"
	AckNoDisplay   = "no_display"
	AckUnsupported = "unsupported"
	AckError       = "error"
)

// Done statuses (CaptureDone.Status).
const (
	DoneOK            = "ok"
	DoneCaptureFailed = "capture_failed"
	DoneEncodeFailed  = "encode_failed"
	DoneNoDisplay     = "no_display"
	DoneTooLarge      = "too_large"
	DoneCancelled     = "cancelled"
)

// Size limits.
const (
	DefaultChunkSize = 128 << 10
	MaxChunkSize     = 256 << 10
	MaxImageBytes    = 32 << 20
)

// Shot ID length bounds.
const (
	MinShotIDLen = 16
	MaxShotIDLen = 64
)

// CaptureRequest asks a device to capture a screenshot.
type CaptureRequest struct {
	ID        string `cbor:"1,keyasint,omitempty" json:"id,omitempty"` // backend-generated, unguessable
	Format    string `cbor:"2,keyasint,omitempty" json:"format,omitempty"`
	MaxWidth  int    `cbor:"3,keyasint,omitempty" json:"maxWidth,omitempty"`
	Quality   int    `cbor:"4,keyasint,omitempty" json:"quality,omitempty"`
	Source    string `cbor:"5,keyasint,omitempty" json:"source,omitempty"`
	Display   int    `cbor:"6,keyasint,omitempty" json:"display,omitempty"`
	ChunkSize int    `cbor:"7,keyasint,omitempty" json:"chunkSize,omitempty"` // default DefaultChunkSize, cap MaxChunkSize
}

// CaptureAck is the immediate reply to a CaptureRequest.
type CaptureAck struct {
	ID      string `cbor:"1,keyasint,omitempty" json:"id,omitempty"`
	Status  string `cbor:"2,keyasint,omitempty" json:"status,omitempty"`
	Message string `cbor:"3,keyasint,omitempty" json:"message,omitempty"`
}

// CaptureDone is published after the last chunk (or on failure).
type CaptureDone struct {
	ID        string `cbor:"1,keyasint,omitempty" json:"id,omitempty"`
	Status    string `cbor:"2,keyasint,omitempty" json:"status,omitempty"`
	Chunks    int    `cbor:"3,keyasint,omitempty" json:"chunks,omitempty"`
	Size      int64  `cbor:"4,keyasint,omitempty" json:"size,omitempty"`
	SHA256    string `cbor:"5,keyasint,omitempty" json:"sha256,omitempty"` // hex
	Format    string `cbor:"6,keyasint,omitempty" json:"format,omitempty"`
	Width     int    `cbor:"7,keyasint,omitempty" json:"width,omitempty"`
	Height    int    `cbor:"8,keyasint,omitempty" json:"height,omitempty"`
	Source    string `cbor:"9,keyasint,omitempty" json:"source,omitempty"`
	CaptureMs int64  `cbor:"10,keyasint,omitempty" json:"captureMs,omitempty"`
	EncodeMs  int64  `cbor:"11,keyasint,omitempty" json:"encodeMs,omitempty"`
	PublishMs int64  `cbor:"12,keyasint,omitempty" json:"publishMs,omitempty"`
	Message   string `cbor:"13,keyasint,omitempty" json:"message,omitempty"`
}

// ValidShotID reports whether s is a URL-safe base32/hex token of 16..64
// characters ([A-Za-z0-9] plus '-' and '_'); no dots or NATS wildcards.
func ValidShotID(s string) bool {
	if len(s) < MinShotIDLen || len(s) > MaxShotIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenByte(s[i], true) {
			return false
		}
	}
	return true
}

func tokenByte(c byte, allowDashUnderscore bool) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case allowDashUnderscore && (c == '-' || c == '_'):
		return true
	}
	return false
}

// validDeviceToken accepts a single non-empty subject token free of dots,
// wildcards, whitespace and control characters.
func validDeviceToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenByte(s[i], true) {
			return false
		}
	}
	return true
}

// RequestSubject returns the v2 request subject for a device.
func RequestSubject(deviceID string) string { return fmt.Sprintf(SubjectRequestFmt, deviceID) }

// ChunkSubject returns the subject for chunk seq of a shot.
func ChunkSubject(deviceID, shotID string, seq int) string {
	return fmt.Sprintf(SubjectChunkFmt, deviceID, shotID, seq)
}

// DoneSubject returns the completion subject of a shot.
func DoneSubject(deviceID, shotID string) string {
	return fmt.Sprintf(SubjectDoneFmt, deviceID, shotID)
}

// ErrBadSubject is returned (wrapped) by ParseChunkSubject for malformed input.
var ErrBadSubject = errors.New("screenshot: malformed subject")

// ParseChunkSubject parses an ingest subject. For the completion subject it
// returns done=true and seq=0. Anything that is not exactly
// edge.<id>.screenshot.<shotID>.<6-digit seq|done> with a valid shot ID is
// rejected.
func ParseChunkSubject(subject string) (deviceID, shotID string, seq int, done bool, err error) {
	parts := strings.Split(subject, ".")
	if len(parts) != 5 || parts[0] != "edge" || parts[2] != "screenshot" {
		return "", "", 0, false, fmt.Errorf("%w: %q", ErrBadSubject, subject)
	}
	if !validDeviceToken(parts[1]) || !ValidShotID(parts[3]) {
		return "", "", 0, false, fmt.Errorf("%w: bad device or shot id in %q", ErrBadSubject, subject)
	}
	last := parts[4]
	if last == DoneToken {
		return parts[1], parts[3], 0, true, nil
	}
	if len(last) != 6 {
		return "", "", 0, false, fmt.Errorf("%w: bad seq in %q", ErrBadSubject, subject)
	}
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return "", "", 0, false, fmt.Errorf("%w: bad seq in %q", ErrBadSubject, subject)
		}
	}
	n, convErr := strconv.Atoi(last)
	if convErr != nil {
		return "", "", 0, false, fmt.Errorf("%w: bad seq in %q", ErrBadSubject, subject)
	}
	return parts[1], parts[3], n, false, nil
}
