package updates

import (
	"bytes"
	"encoding/gob"
)

const AdmiralUpdatesProtocol = "/admiral/updates/1.0.0"

// UpdateMessage is a versatile message for the update protocol.
// Different fields are populated depending on the message's purpose.
type UpdateMessage struct {
	// Client -> Server: To check for updates based on current versions.
	CheckForUpdate *CurrentVersions `json:"checkForUpdate,omitempty"`

	// Server -> Client: To command a client to perform a specific update.
	PerformUpdate *UpdateCommand `json:"performUpdate,omitempty"`

	// Client -> Server: To request a list of available versions.
	GetAvailable *GetAvailableRequest `json:"getAvailable,omitempty"`

	// Server -> Client: To respond with a list of available versions and URLs.
	AvailableReleases *AvailableReleases `json:"availableReleases,omitempty"`
}

// CurrentVersions is sent by a client with its current state.
type CurrentVersions struct {
	CoreVersion       string            `json:"coreVersion"`
	SupervisorVersion string            `json:"supervisorVersion"`
	ModuleVersions    map[string]string `json:"moduleVersions"`
}

// UpdateCommand is sent by the server to instruct a client to update.
type UpdateCommand struct {
	Component string `json:"component"` // "core", "supervisor", or module name
	Version   string `json:"version"`
	URL       string `json:"url"`
}

// GetAvailableRequest is sent by a client to ask for available software.
type GetAvailableRequest struct {
	// If empty, query all. Otherwise, filter for specific components.
	Components []string `json:"components,omitempty"`
}

// AvailableReleases contains a list of software releases with download URLs.
type AvailableReleases struct {
	Releases []ReleaseInfo `json:"releases"`
}

// ReleaseInfo describes a single software release.
type ReleaseInfo struct {
	Component string `json:"component"` // "core", "supervisor", or module name
	Version   string `json:"version"`
	URL       string `json:"url"`
}

func init() {
	// Register types with gob for serialization
	gob.Register(UpdateMessage{})
	gob.Register(CurrentVersions{})
	gob.Register(UpdateCommand{})
	gob.Register(GetAvailableRequest{})
	gob.Register(AvailableReleases{})
	gob.Register(ReleaseInfo{})
	gob.Register([]ReleaseInfo{})
	gob.Register(map[string]string{})
	gob.Register([]string{})
}

// Encode serializes the UpdateMessage using gob encoding
func (m *UpdateMessage) Encode() ([]byte, error) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)
	if err := encoder.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeUpdateMessage deserializes UpdateMessage from gob encoding
func DecodeUpdateMessage(data []byte) (*UpdateMessage, error) {
	var msg UpdateMessage
	buf := bytes.NewBuffer(data)
	decoder := gob.NewDecoder(buf)
	if err := decoder.Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}
