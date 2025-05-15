package hcrypto

// Protocol and message constants.
const (
	// Protocol multi-stream identifier.
	ID = "/libp2p/xwing-dilithium-chacha/1.0.0"

	// Framing sizes.
	maxHandshakeMessageSize = 1 << 18 // for handshake framing
	maxBufferedBytes        = 1 << 20 // maximum of 1MB internal buffering

	// AEAD encryption parameters.
	NonceSize      = 12
	TagSize        = 16
	MaxMessageSize = 1 << 20 // maximum size for application payloads

	// For symmetric key derivation: each derived key is 32 bytes.
	FinalKeySize = 32

	// Key confirmation messages
	KeyConfirmationClientFinished = "hcrypto_client_finished_v1"
	KeyConfirmationServerFinished = "hcrypto_server_finished_v1"
)
