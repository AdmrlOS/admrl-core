package updates

import (
	"encoding/json"
	"fmt"
)

// ReleaseManifestSchema is the schema string of a signed release manifest.
const ReleaseManifestSchema = "admiral.system-manifest/v1"

const (
	// MaxSignedReleases bounds UpdateOperation.Releases.
	MaxSignedReleases = 8
	// MaxSignedReleaseSize bounds SignedRelease.Manifest in bytes.
	MaxSignedReleaseSize = 1 << 20
)

// SignedRelease is one build-server-signed release manifest, exactly as
// published (admiral.system-manifest/v1 JSON). Signature is Ed25519 over
// Manifest by KeyID.
type SignedRelease struct {
	Manifest  []byte `json:"manifest" cbor:"1,keyasint"`
	Signature []byte `json:"signature" cbor:"2,keyasint"`
	KeyID     string `json:"key_id" cbor:"3,keyasint"`
}

// ReleaseManifestView is the part of a signed release manifest a device
// checks content against. Unknown fields are ignored: the manifest grows.
type ReleaseManifestView struct {
	Schema       string `json:"schema"`
	Component    string `json:"component"`
	Target       string `json:"target,omitempty"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
	Files        []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// ParseReleaseManifest decodes manifest bytes whose signature the caller has
// already verified, and refuses an oversized manifest or an unknown schema.
func ParseReleaseManifest(manifest []byte) (*ReleaseManifestView, error) {
	if len(manifest) > MaxSignedReleaseSize {
		return nil, fmt.Errorf("release manifest too large")
	}
	var m ReleaseManifestView
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	if m.Schema != ReleaseManifestSchema {
		return nil, fmt.Errorf("release manifest: unknown schema %q", m.Schema)
	}
	return &m, nil
}

// Covers reports whether the manifest lists the content. component is the
// manifest's component name. With a path (a slot file) the manifest must list
// that path with that sha256; version is not compared, because a composed
// slot carries a version of its own. With path "" (a single-artifact
// operation such as the agent binary) the manifest must be of that version
// and list the sha256 under any path. An empty sha256 is never covered.
func (m *ReleaseManifestView) Covers(component, version, path, sha256 string) bool {
	if m == nil || sha256 == "" || m.Component != component {
		return false
	}
	if path == "" && m.Version != version {
		return false
	}
	for _, f := range m.Files {
		if f.SHA256 == sha256 && (path == "" || f.Path == path) {
			return true
		}
	}
	return false
}
