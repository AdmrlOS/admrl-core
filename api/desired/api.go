// Package desired is the wire contract for the unified desired-state bundle:
// one document that carries everything the backend wants a device to run and
// be (workload, network, identity, system settings, secret references),
// rendered by the backend from the Device/Fleet/Configuration documents.
//
// Subjects:
//
//	backend.<deviceID>.desired.pull   device -> backend request PullRequest /
//	                                  reply PullReply. Replaces config.pull +
//	                                  identity + network GET_CONFIG on connect.
//	                                  The reply never carries secret content.
//	cmd.<deviceID>.desired            backend -> device push Push; device replies
//	                                  Ack immediately, applies asynchronously
//	                                  and reports via backend.<id>.state.
//	                                  Secret content rides here only (the
//	                                  device-private subject).
//
// Compatibility: a legacy device never sends desired.pull and keeps using the
// legacy subjects, which the backend serves from the same renderer. A device
// that sends desired.pull and gets no responder (legacy backend) falls back to
// the legacy sequence. The backend records the protocol per device and never
// pushes both cmd.<id>.container and cmd.<id>.desired to the same device.
package desired

import (
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/network"
)

// Protocol is the desired-state protocol version this package describes.
const Protocol = 1

// PullRequest is sent on connect and whenever the device suspects drift.
type PullRequest struct {
	Protocol int `json:"protocol" cbor:"1,keyasint,omitempty"`
	// KnownGeneration/KnownRevision identify the bundle the device currently
	// holds; the backend answers Unchanged when they match.
	KnownGeneration int64  `json:"knownGeneration" cbor:"2,keyasint,omitempty"`
	KnownRevision   string `json:"knownRevision,omitempty" cbor:"3,keyasint,omitempty"`
	AgentVersion    string `json:"agentVersion,omitempty" cbor:"4,keyasint,omitempty"`
	// BootID lets the backend correlate the pull with a reboot.
	BootID string `json:"bootId,omitempty" cbor:"5,keyasint,omitempty"`
}

// PullReply is the answer. Exactly one of Unchanged, Bundle or Error is
// meaningful.
type PullReply struct {
	Unchanged bool    `json:"unchanged" cbor:"1,keyasint,omitempty"`
	Bundle    *Bundle `json:"bundle,omitempty" cbor:"2,keyasint,omitempty"`
	Error     string  `json:"error,omitempty" cbor:"3,keyasint,omitempty"`
	// SecretsPending is true when the bundle references secrets whose content
	// the backend will deliver with a following cmd.<id>.desired push.
	SecretsPending bool `json:"secretsPending" cbor:"4,keyasint,omitempty"`
}

// Bundle is the rendered desired state for one device.
type Bundle struct {
	// Generation is metadata.generation of the Device document that produced
	// this bundle. Monotonic per device.
	Generation int64 `json:"generation" cbor:"1,keyasint,omitempty"`
	// Revision is a content hash over every section below except Secrets
	// content (SecretRefs are hashed, Secrets are not). Two bundles with the
	// same Revision are byte-identical in effect.
	Revision   string    `json:"revision" cbor:"2,keyasint,omitempty"`
	RenderedAt time.Time `json:"renderedAt" cbor:"3,keyasint,omitempty"`

	// Workload is byte-identical to what cmd.<id>.container carries for a
	// legacy device (Version and ConfigurationName included), so the device's
	// equivalence check is unchanged.
	Workload *container.Configuration      `json:"workload,omitempty" cbor:"4,keyasint,omitempty"`
	Network  *network.NetworkConfiguration `json:"network,omitempty" cbor:"5,keyasint,omitempty"`
	// Identity carries ident/updateWindow/features exactly as the legacy
	// identity reply does. Control is never set in a bundle.
	Identity *device.IdentityMessage `json:"identity,omitempty" cbor:"6,keyasint,omitempty"`
	System   *SystemSpec             `json:"system,omitempty" cbor:"7,keyasint,omitempty"`
	// SecretRefs lists the secret files in effect without content.
	SecretRefs []SecretRef `json:"secretRefs" cbor:"8,keyasint,omitempty"`
	// Secrets carries content. Only ever set on cmd.<id>.desired pushes.
	Secrets []container.SecretFile `json:"secrets,omitempty" cbor:"9,keyasint,omitempty"`
	// Source says where the bundle came from: backend | legacy-backend. Local
	// edits are not bundles; they are a LocalOverride merged on top (see
	// api/state).
	Source string `json:"source,omitempty" cbor:"10,keyasint,omitempty"`
}

// SecretRef identifies a secret file without its content.
type SecretRef struct {
	ID     string `json:"id" cbor:"1,keyasint,omitempty"`
	Path   string `json:"path" cbor:"2,keyasint,omitempty"`
	SHA256 string `json:"sha256" cbor:"3,keyasint,omitempty"`
	Mode   uint32 `json:"mode,omitempty" cbor:"4,keyasint,omitempty"`
}

// SystemSpec is the operating-system level desired state. Every field is
// optional; nil/empty means "leave as is" so a legacy backend that renders no
// SystemSpec changes nothing on the device.
type SystemSpec struct {
	// PowerMode is a board-specific power profile name (Jetson nvpmodel).
	PowerMode string `json:"powerMode,omitempty" cbor:"1,keyasint,omitempty"`
	// Updates narrows the device's update behaviour.
	Updates *UpdatesSpec `json:"updates,omitempty" cbor:"2,keyasint,omitempty"`
	// DiagnosticsMode inhibits the workload while true.
	DiagnosticsMode *bool `json:"diagnosticsMode,omitempty" cbor:"3,keyasint,omitempty"`
	// Bluetooth ownership: "system" (provisioning) | "workload" | "off".
	Bluetooth string `json:"bluetooth,omitempty" cbor:"4,keyasint,omitempty"`
	// Hostname override for the device.
	Hostname string `json:"hostname,omitempty" cbor:"5,keyasint,omitempty"`
	// Timezone (IANA) for the local console.
	Timezone string `json:"timezone,omitempty" cbor:"6,keyasint,omitempty"`
}

// UpdatesSpec pins or channels OS updates.
type UpdatesSpec struct {
	Channel string            `json:"channel,omitempty" cbor:"1,keyasint,omitempty"`
	Pins    map[string]string `json:"pins,omitempty" cbor:"2,keyasint,omitempty"` // component -> version
	// Paused stops the device from installing any update.
	Paused bool `json:"paused,omitempty" cbor:"3,keyasint,omitempty"`
}

// Push is the backend -> device message. Either a full Bundle, or a
// RevisionHint telling the device to pull (cheap fan-out for large fleets).
type Push struct {
	Bundle       *Bundle `json:"bundle,omitempty" cbor:"1,keyasint,omitempty"`
	RevisionHint string  `json:"revisionHint,omitempty" cbor:"2,keyasint,omitempty"`
	Generation   int64   `json:"generation,omitempty" cbor:"3,keyasint,omitempty"`
	// StageOnly asks the device to fetch images and prepare but not activate
	// until the next Push without it or the update window opens.
	StageOnly bool `json:"stageOnly,omitempty" cbor:"4,keyasint,omitempty"`
	// ClearLocalOverride lists local-override paths the device must drop
	// (operator chose "discard" in the dashboard). "*" clears everything. The
	// device honours this only from its cmd.<id>.desired subject.
	ClearLocalOverride []string `json:"clearLocalOverride,omitempty" cbor:"5,keyasint,omitempty"`
}

// Ack is the device's immediate reply to a Push.
type Ack struct {
	Accepted   bool   `json:"accepted" cbor:"1,keyasint,omitempty"`
	Generation int64  `json:"generation" cbor:"2,keyasint,omitempty"`
	Revision   string `json:"revision,omitempty" cbor:"3,keyasint,omitempty"`
	// Error is set when the bundle was rejected before apply (malformed,
	// older generation than held, busy).
	Error string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
	// Unchanged is true when the device already holds this revision.
	Unchanged bool `json:"unchanged,omitempty" cbor:"5,keyasint,omitempty"`
}
