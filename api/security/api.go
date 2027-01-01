// Package security is the wire format of a device's security events: what its
// threat detection saw, sent on Subject(deviceID).
//
// Kinds and keys are append-only. Everything in a batch comes from a device,
// and much of it from a workload on that device: Decode bounds it.
package security

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// Subject is where a device publishes its batches.
func Subject(deviceID string) string { return "edge." + deviceID + ".telemetry.security" }

// SubjectAll matches the batches of every device.
const SubjectAll = "edge.*.telemetry.security"

// Limits of one batch. Clamp makes an event fit; Decode refuses what does not.
const (
	MaxBatchEvents = 64
	MaxBatchBytes  = 64 << 10
	MaxString      = 512
	MaxDetail      = 8
	MaxDetailValue = 200
	MaxArgs        = 64
	MaxArgsBytes   = 4 << 10
)

// Severity of an event.
type Severity uint8

const (
	SeverityInfo Severity = iota + 1
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	}
	return "unknown"
}

// Outcome says whether the device stopped what it saw.
type Outcome string

const (
	OutcomeBlocked  Outcome = "blocked"
	OutcomeAllowed  Outcome = "allowed"
	OutcomeObserved Outcome = "observed"
)

// Kind names what was seen.
type Kind string

// Kinds from what the agent does itself.
const (
	KindAgentUnsigned     Kind = "agent.unsigned"          // the launcher found an agent without a valid signature
	KindSecureBootChanged Kind = "boot.secureboot_changed" // on or off, unlike at the last boot
	KindSlotRefused       Kind = "boot.slot_refused"       // an OS image failed its signature or hash check
	KindImageRefused      Kind = "image.signature_refused" // a workload image failed the signature policy
	KindKeyRecovery       Kind = "storage.key_recovery"    // the disk was opened with the recovery key
	KindUSBBlocked        Kind = "usb.blocked"             // the USB policy blocked a device
	KindFirewallRefused   Kind = "firewall.refused"        // packets to ports nothing serves, by the hour
	KindConsoleShell      Kind = "access.console_shell"    // a root shell was opened at the device
	KindConsoleRefused    Kind = "access.console_refused"  // wrong access code at the console or over Bluetooth
	KindSSHSession        Kind = "access.ssh_session"      // a remote session began
	KindSSHRefused        Kind = "access.ssh_refused"      // a key or certificate was refused
	KindPolicyWeakened    Kind = "policy.weakened"         // a security setting was turned off or lowered
	KindSuppressed        Kind = "events.suppressed"       // over the hourly limit: Count were left out
)

// Kinds from the kernel's process notifications.
const (
	KindShellInService Kind = "process.shell_in_service"   // a shell nobody configured or asked for
	KindNotInImage     Kind = "process.not_in_image"       // a program the service's image does not contain
	KindUnexpectedHost Kind = "process.unexpected_on_host" // a program outside the read-only system
)

// severities holds every kind a device may send, with its severity.
var severities = map[Kind]Severity{
	KindAgentUnsigned: SeverityHigh, KindSecureBootChanged: SeverityHigh, KindSlotRefused: SeverityHigh,
	KindImageRefused: SeverityHigh, KindKeyRecovery: SeverityMedium, KindUSBBlocked: SeverityMedium,
	KindFirewallRefused: SeverityLow, KindConsoleShell: SeverityMedium, KindConsoleRefused: SeverityMedium,
	KindSSHSession: SeverityInfo, KindSSHRefused: SeverityMedium, KindPolicyWeakened: SeverityMedium,
	KindSuppressed: SeverityMedium, KindShellInService: SeverityMedium, KindNotInImage: SeverityHigh,
	KindUnexpectedHost: SeverityHigh,
}

// Severity is the severity of a kind, and false for a kind this version does
// not know. The receiver uses it instead of the one on the wire: a device
// cannot play its own events down.
func (k Kind) Severity() (Severity, bool) {
	s, ok := severities[k]
	return s, ok
}

// Batch is one message.
type Batch struct {
	Events []Event `json:"events" cbor:"1,keyasint"`
}

// Event is one thing a device saw.
type Event struct {
	ID [16]byte `json:"id" cbor:"1,keyasint"`
	// Boot is the boot ID. Seq rises by one within it and is never reused, so
	// a hole is an event that got lost or was held back.
	Boot string `json:"boot" cbor:"2,keyasint"`
	Seq  uint64 `json:"seq" cbor:"3,keyasint"`
	// TimeMillis is the device's clock, Unix milliseconds.
	TimeMillis int64    `json:"timeMillis" cbor:"4,keyasint"`
	Kind       Kind     `json:"kind" cbor:"5,keyasint"`
	Severity   Severity `json:"severity" cbor:"6,keyasint"`
	Outcome    Outcome  `json:"outcome" cbor:"7,keyasint"`
	// Object is what it happened to: a USB ID, a port, an image, a file.
	Object string `json:"object,omitempty" cbor:"8,keyasint,omitempty"`
	// Actor is who did it, when known: an email, a key's fingerprint, "console".
	Actor string `json:"actor,omitempty" cbor:"9,keyasint,omitempty"`
	// Service is the workload service it came from.
	Service string   `json:"service,omitempty" cbor:"10,keyasint,omitempty"`
	Process *Process `json:"process,omitempty" cbor:"11,keyasint,omitempty"`
	// Count is how often it was seen; 0 means once. FirstMillis is then the
	// time of the first.
	Count       uint32            `json:"count,omitempty" cbor:"12,keyasint,omitempty"`
	FirstMillis int64             `json:"firstMillis,omitempty" cbor:"13,keyasint,omitempty"`
	Detail      map[string]string `json:"detail,omitempty" cbor:"14,keyasint,omitempty"`
}

// Process is the program behind an event.
type Process struct {
	Path       string `json:"path" cbor:"1,keyasint"`
	ParentPath string `json:"parentPath,omitempty" cbor:"2,keyasint,omitempty"`
	UID        uint32 `json:"uid" cbor:"3,keyasint"`
	// Args are the full arguments. They can hold passwords: whoever shows them
	// to a person hides them first.
	Args []string `json:"args,omitempty" cbor:"4,keyasint,omitempty"`
	// ArgsCut: the arguments were longer than the limits.
	ArgsCut bool `json:"argsCut,omitempty" cbor:"5,keyasint,omitempty"`
}

// clip shortens s to n bytes without splitting a character, and makes it valid
// UTF-8: a file name need not be, and CBOR text has to be.
func clip(s string, n int) string {
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "?")
}

// Clamp makes the event fit the limits. It keeps the smallest detail keys, so
// the same event always clamps the same way.
func (e *Event) Clamp() {
	for _, s := range []*string{&e.Boot, &e.Object, &e.Actor, &e.Service} {
		*s = clip(*s, MaxString)
	}
	if len(e.Detail) > 0 {
		out := make(map[string]string, min(len(e.Detail), MaxDetail))
		for _, k := range slices.Sorted(maps.Keys(e.Detail)) {
			if len(out) == MaxDetail {
				break
			}
			out[clip(k, MaxDetailValue)] = clip(e.Detail[k], MaxDetailValue)
		}
		e.Detail = out
	}
	if e.Process == nil {
		return
	}
	p := *e.Process
	p.Path, p.ParentPath = clip(p.Path, MaxString), clip(p.ParentPath, MaxString)
	left, args := MaxArgsBytes, make([]string, 0, min(len(p.Args), MaxArgs))
	for _, a := range p.Args {
		if len(args) == MaxArgs || left == 0 {
			p.ArgsCut = true
			break
		}
		c := clip(a, left)
		p.ArgsCut = p.ArgsCut || len(a) > left
		// Replacing bad bytes never makes it longer: "?" is one byte.
		left -= len(c)
		args = append(args, c)
	}
	p.Args = args
	e.Process = &p
}

var errLimits = errors.New("over the limits")

func (e *Event) check() error {
	switch {
	case e.Seq == 0 || e.Kind == "" || e.Boot == "":
		return errors.New("no kind, boot or number")
	case len(e.Kind) > MaxString || len(e.Outcome) > MaxString || len(e.Boot) > MaxString || len(e.Object) > MaxString ||
		len(e.Actor) > MaxString || len(e.Service) > MaxString || len(e.Detail) > MaxDetail:
		return errLimits
	}
	for k, v := range e.Detail {
		if len(k) > MaxDetailValue || len(v) > MaxDetailValue {
			return errLimits
		}
	}
	if p := e.Process; p != nil {
		n := 0
		for _, a := range p.Args {
			n += len(a)
		}
		if len(p.Path) > MaxString || len(p.ParentPath) > MaxString || len(p.Args) > MaxArgs || n > MaxArgsBytes {
			return errLimits
		}
	}
	return nil
}

// Encode returns messages of whole events that each fit one batch. The events
// must be clamped.
func Encode(events []Event) ([][]byte, error) {
	var out [][]byte
	for len(events) > 0 {
		n := min(len(events), MaxBatchEvents)
		for {
			b, err := encMode.Marshal(Batch{Events: events[:n]})
			if err != nil {
				return nil, err
			}
			if len(b) <= MaxBatchBytes {
				out, events = append(out, b), events[n:]
				break
			}
			if n == 1 {
				return nil, errLimits
			}
			n /= 2
		}
	}
	return out, nil
}

// MessageID names a message, so that one sent twice is stored once.
func MessageID(payload []byte) string {
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:16])
}

// Decode reads one message. An error means nothing in it can be trusted.
func Decode(payload []byte) (*Batch, error) {
	if len(payload) > MaxBatchBytes {
		return nil, errLimits
	}
	var b Batch
	if err := decMode.Unmarshal(payload, &b); err != nil {
		return nil, err
	}
	if len(b.Events) > MaxBatchEvents {
		return nil, errLimits
	}
	for i := range b.Events {
		if err := b.Events[i].check(); err != nil {
			return nil, fmt.Errorf("event %d: %w", i, err)
		}
	}
	return &b, nil
}

var encMode = func() cbor.EncMode {
	m, err := cbor.EncOptions{Sort: cbor.SortCanonical}.EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Newer devices may send keys this version does not know: ignored.
var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden,
		MaxNestedLevels: 6, MaxArrayElements: 256, MaxMapPairs: 64}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()
