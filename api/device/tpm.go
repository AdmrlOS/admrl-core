package device

// TPM identity.
//
// A device with a TPM (or TPM-like firmware environment) reports the public
// part of its Endorsement Key at onboarding. The EK is derived from a seed
// burned into the TPM, so it survives an OS reinstall or factory reset and
// gives the control plane a stable identifier to link successive installs of
// the same hardware. The identity is informational: it is stored and
// reported, never used to authenticate or authorise a device.
//
// The onboarding claim is unsigned. It becomes "attested" once the device
// completes a credential-activation exchange, which proves an Attestation Key
// and the claimed EK live in the same TPM:
//
//  1. backend.<id>.tpm.challenge  TPMChallengeRequest  -> TPMChallengeResponse
//  2. backend.<id>.tpm.attest     TPMAttestRequest     -> TPMAttestResponse
//
// Boot attestation (capability "attest.quote") adds a third step. The device
// sets QuoteAK in step 1 with an ECC P-256 Attestation Key, the backend
// answers with a QuoteNonce, and after step 2 the device sends one quote:
//
//  3. backend.<id>.tpm.quote      TPMQuoteRequest      -> TPMQuoteResponse
//
// The quote is over TPMQuotePCRs in the SHA-256 bank, signed by that key,
// with the nonce as its qualifying data. The backend checks it against the
// firmware event log and the boot statements of the releases it published.
// A backend asks for it by setting "attest" in the onboard or renew reply;
// an agent never quotes unasked.

// TPMClaim is carried in the onboarding request (cbor key "tpm").
type TPMClaim struct {
	// EKPublic is the TPMT_PUBLIC of the RSA-2048 EK (default TCG template).
	EKPublic []byte `json:"ekPublic" cbor:"1,keyasint"`
	// EKCert is the DER manufacturer EK certificate, when the TPM has one.
	EKCert []byte `json:"ekCert,omitempty" cbor:"2,keyasint,omitempty"`
}

// TPMChallengeRequest asks for a credential-activation challenge.
type TPMChallengeRequest struct {
	// AKPublic is the TPMT_PUBLIC of a fresh restricted signing key created
	// under the EK's TPM. Its name is bound into the challenge.
	AKPublic []byte `json:"akPublic" cbor:"1,keyasint"`
	// QuoteAK says the key is the ECC P-256 quote key and the device will
	// send a quote after the activation. An old backend ignores it and
	// answers without a nonce: the device then stops after step 2.
	QuoteAK bool `json:"quoteAk,omitempty" cbor:"2,keyasint,omitempty"`
	// Claim is the EK claim, sent with QuoteAK by a device that was asked
	// to attest, so that a device nobody asks never reads its EK. The
	// backend stores it as it stores the onboarding claim.
	Claim *TPMClaim `json:"claim,omitempty" cbor:"3,keyasint,omitempty"`
}

// TPMChallengeResponse carries the TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET
// (each with its 2-byte size prefix) for TPM2_ActivateCredential.
type TPMChallengeResponse struct {
	CredentialBlob  []byte `json:"credentialBlob,omitempty" cbor:"1,keyasint,omitempty"`
	EncryptedSecret []byte `json:"encryptedSecret,omitempty" cbor:"2,keyasint,omitempty"`
	Error           string `json:"error,omitempty" cbor:"3,keyasint,omitempty"`
	// QuoteNonce (TPMQuoteNonceSize bytes) is set when the backend wants the
	// quote of step 3; it is the quote's qualifying data, used once.
	QuoteNonce []byte `json:"quoteNonce,omitempty" cbor:"4,keyasint,omitempty"`
}

// TPMAttestRequest returns the secret recovered by ActivateCredential.
type TPMAttestRequest struct {
	Secret []byte `json:"secret" cbor:"1,keyasint"`
}

// TPMAttestResponse reports the outcome of the exchange.
type TPMAttestResponse struct {
	Attested bool   `json:"attested" cbor:"1,keyasint"`
	Error    string `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
}

// TPMQuotePCRs are the PCRs of the quote (SHA-256 bank): the boot chain (4),
// the Secure Boot policy (7), the boot statement the loader measured (11)
// and the agent binaries the launcher started this boot (TPMAgentPCR).
var TPMQuotePCRs = [...]int{4, 7, 11, TPMAgentPCR}

const (
	// TPMAgentPCR is the PCR the launcher extends with the SHA-256 of each
	// distinct agent binary it starts, on an OS whose signed command line
	// says admrl.agent_measure=1. It stays zero everywhere else.
	TPMAgentPCR = 13
	// TPMAgentLaunchesMax bounds TPMQuoteRequest.AgentLaunches.
	TPMAgentLaunchesMax = 16
)

const (
	// CapAttestQuote is the capability an agent advertises when it can run
	// step 3.
	CapAttestQuote = "attest.quote"
	// OnboardReplyAttest is the key of the onboard and renew replies (CBOR
	// bool, absent means false) that asks the agent to run the exchange.
	OnboardReplyAttest = "attest"
	// TPMQuoteNonceSize is the length of QuoteNonce.
	TPMQuoteNonceSize = 32
	// TPMEventLogMax caps TPMQuoteRequest.EventLog. A longer log is not
	// sent: the device sets LogTruncated and the verdict is cannot_verify.
	TPMEventLogMax = 512 << 10
	// TPMQuoteMessageMax caps the whole step 3 message.
	TPMQuoteMessageMax = 640 << 10
)

// TPMQuoteRequest is the quote of step 3.
type TPMQuoteRequest struct {
	// Quoted is the TPMS_ATTEST the TPM signed (without a size prefix).
	Quoted []byte `json:"quoted" cbor:"1,keyasint"`
	// Signature is the TPMT_SIGNATURE (ECDSA P-256, SHA-256) over Quoted.
	Signature []byte `json:"signature" cbor:"2,keyasint"`
	// EventLog is the firmware's TCG2 event log as the kernel exposes it.
	EventLog []byte `json:"eventLog,omitempty" cbor:"3,keyasint,omitempty"`
	// LogTruncated: the log was longer than TPMEventLogMax and is not sent.
	LogTruncated bool `json:"logTruncated,omitempty" cbor:"4,keyasint,omitempty"`
	// AgentLaunches are the SHA-256 digests the launcher extended into
	// TPMAgentPCR this boot, in order (at most TPMAgentLaunchesMax). The
	// firmware event log does not hold them, so the backend replays that
	// PCR from this list. Absent when the launcher measured nothing.
	AgentLaunches [][]byte `json:"agentLaunches,omitempty" cbor:"5,keyasint,omitempty"`
}

// TPMQuoteResponse is the backend's verdict.
type TPMQuoteResponse struct {
	// Verdict is one of the AttestVerdict values.
	Verdict string `json:"verdict,omitempty" cbor:"1,keyasint,omitempty"`
	// Reason is one of the AttestReason values; empty for attested.
	Reason string `json:"reason,omitempty" cbor:"2,keyasint,omitempty"`
	// ValidUntil is the Unix time the verdict stands until.
	ValidUntil int64 `json:"validUntil,omitempty" cbor:"3,keyasint,omitempty"`
	// Error is set when the message itself was refused (no verdict stored).
	Error string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
}

// Attestation verdicts. "waived" and "not_asked" are backend states and never
// travel in a TPMQuoteResponse.
const (
	AttestVerdictAttested     = "attested"
	AttestVerdictWaived       = "waived"
	AttestVerdictFailed       = "failed"
	AttestVerdictCannotVerify = "cannot_verify"
	AttestVerdictUnattestable = "unattestable"
	AttestVerdictNotAsked     = "not_asked"
)

// Attestation reason codes: a closed list. The first group makes a device
// unattestable (nothing it could do would pass), the second cannot_verify
// (the proof could not be checked this time), the third failed (the proof
// was checked and does not match).
const (
	AttestReasonNoTPM        = "no_tpm"
	AttestReasonNoEKCert     = "ek_no_certificate"
	AttestReasonEKChain      = "ek_chain_unknown"
	AttestReasonNotLoader    = "not_loader_boot"
	AttestReasonBankInactive = "sha256_bank_inactive"
	AttestReasonAgentTooOld  = "agent_too_old"

	AttestReasonLogMissing   = "log_missing"
	AttestReasonLogTooLarge  = "log_too_large"
	AttestReasonLogMalformed = "log_malformed"
	AttestReasonInternal     = "internal"
	// AttestReasonAgentNotMeasured: the release says its launcher measures
	// the agent but TPMAgentPCR is still zero (a platform fault).
	AttestReasonAgentNotMeasured = "agent_not_measured"

	AttestReasonEKMismatch       = "ek_certificate_mismatch"
	AttestReasonAKNotActivated   = "ak_not_activated"
	AttestReasonQuoteSignature   = "quote_signature"
	AttestReasonQuoteNonce       = "quote_nonce"
	AttestReasonQuoteSelection   = "quote_pcr_selection"
	AttestReasonLogReplay        = "log_replay_mismatch"
	AttestReasonStatementUnknown = "statement_unknown"
	AttestReasonStatementRefused = "statement_refused"
	AttestReasonLoaderUnknown    = "loader_unknown"
	// AttestReasonAgentUnknown / AgentRefused: a measured agent binary is not
	// one a published release names, or only a refused release names it.
	AttestReasonAgentUnknown = "agent_unknown"
	AttestReasonAgentRefused = "agent_refused"
)

// AttestVerdictOf is the verdict a reason code belongs to ("" for an unknown
// code or the empty reason).
func AttestVerdictOf(reason string) string {
	switch reason {
	case AttestReasonNoTPM, AttestReasonNoEKCert, AttestReasonEKChain, AttestReasonNotLoader, AttestReasonBankInactive, AttestReasonAgentTooOld:
		return AttestVerdictUnattestable
	case AttestReasonLogMissing, AttestReasonLogTooLarge, AttestReasonLogMalformed, AttestReasonInternal, AttestReasonAgentNotMeasured:
		return AttestVerdictCannotVerify
	case AttestReasonEKMismatch, AttestReasonAKNotActivated, AttestReasonQuoteSignature, AttestReasonQuoteNonce, AttestReasonQuoteSelection,
		AttestReasonLogReplay, AttestReasonStatementUnknown, AttestReasonStatementRefused, AttestReasonLoaderUnknown,
		AttestReasonAgentUnknown, AttestReasonAgentRefused:
		return AttestVerdictFailed
	}
	return ""
}

// AttestReasons lists every reason code.
func AttestReasons() []string {
	return []string{
		AttestReasonNoTPM, AttestReasonNoEKCert, AttestReasonEKChain, AttestReasonNotLoader, AttestReasonBankInactive, AttestReasonAgentTooOld,
		AttestReasonLogMissing, AttestReasonLogTooLarge, AttestReasonLogMalformed, AttestReasonInternal, AttestReasonAgentNotMeasured,
		AttestReasonEKMismatch, AttestReasonAKNotActivated, AttestReasonQuoteSignature, AttestReasonQuoteNonce, AttestReasonQuoteSelection,
		AttestReasonLogReplay, AttestReasonStatementUnknown, AttestReasonStatementRefused, AttestReasonLoaderUnknown,
		AttestReasonAgentUnknown, AttestReasonAgentRefused,
	}
}
