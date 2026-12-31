package identity

import "crypto/sha256"

// The TPM proof of a sign-in (specs/tpm-device-identity.md): a quote by the
// device's TPM-resident P-256 key over the challenge the device already
// signs. It says "same hardware as last time" and nothing else; the nkey and
// the hybrid identity signatures stay what authenticates the device.
//
// The /nonce reply asks for it (KeyTPMProof, a bool, absent means no) and the
// onboard or renew request then carries a TPMProof under the same key. A
// device that is not asked sends what it always sent.

// DomainChallengeTPM prefixes the challenge payload whose SHA-256 is the
// qualifying data of the quote. Frozen once devices ship.
const DomainChallengeTPM = "admiral-identity-challenge-tpm-v1"

// KeyTPMProof is the text key of the ask in the /nonce reply and of the
// TPMProof in the onboard and renew requests.
const KeyTPMProof = "tpm_proof"

// Values of TPMProof.Reason.
const (
	// TPMProofNoTPM: the board has no TPM the agent uses.
	TPMProofNoTPM = "no_tpm"
	// TPMProofFailed: there is a TPM and it did not sign this time.
	TPMProofFailed = "tpm_failed"
)

// TPMProof answers the ask: the quote, or why there is none. An asked device
// always sends one, so its absence means an agent that does not know the ask.
type TPMProof struct {
	// AKPublic is the TPMT_PUBLIC of the signing key (ECC P-256, restricted).
	// A claim until the credential activation proves it is in a TPM.
	AKPublic []byte `json:"akPublic,omitempty" cbor:"1,keyasint,omitempty"`
	// Quoted is the TPMS_ATTEST the TPM signed; its qualifying data is
	// ChallengeTPMNonce of the challenge payload.
	Quoted []byte `json:"quoted,omitempty" cbor:"2,keyasint,omitempty"`
	// Signature is the TPMT_SIGNATURE (ECDSA P-256, SHA-256) over Quoted.
	Signature []byte `json:"signature,omitempty" cbor:"3,keyasint,omitempty"`
	// Reason is TPMProofNoTPM or TPMProofFailed when there is no quote.
	Reason string `json:"reason,omitempty" cbor:"4,keyasint,omitempty"`
}

// ChallengeTPMNonce is the qualifying data of the quote for a challenge
// payload: SHA-256 over DomainChallengeTPM and the payload.
func ChallengeTPMNonce(payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte(DomainChallengeTPM))
	h.Write(payload)
	return h.Sum(nil)
}
