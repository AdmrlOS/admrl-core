package sigverify

import (
	"errors"
	"slices"
)

var (
	// ErrNotVerified means no signer set (or not both roles) completed.
	ErrNotVerified = errors.New("sigverify: signatures do not satisfy the policy")
	// ErrBelowFloor means revocation leaves fewer families than the compiled
	// floor for the purpose: two for root class, one for online.
	ErrBelowFloor = errors.New("sigverify: policy leaves too few algorithm families")
	// ErrTooManySigs means more than MaxSigs signatures.
	ErrTooManySigs = errors.New("sigverify: too many signatures")
	// ErrPurpose means the purpose is not one this verifier knows.
	ErrPurpose = errors.New("sigverify: unknown purpose")
	// ErrUnknownFamily means the policy requires a family with no
	// registered algorithm, which this verifier can never satisfy.
	ErrUnknownFamily = errors.New("sigverify: policy requires an unknown algorithm family")
	// ErrTrust means the trust set holds a kid twice.
	ErrTrust = errors.New("sigverify: duplicate kid in trust set")
)

// Signer is one signer set that completed.
type Signer struct {
	KeyID string
	Role  string
}

// Result lists the signer sets that completed, for logs and audit.
type Result struct {
	Signers []Signer
}

// Verify checks sigs over msg against the trust set under pol for purpose.
// A nil pol means DefaultPolicy; the families required are always at least
// those of DefaultPolicy.
//
// A signer set is the signatures sharing one kid. It completes when every
// key its entry holds, of an algorithm not revoked, has a valid signature in
// the set (ratchet), and the entry holds a key of every family the purpose
// requires that is not revoked. An entry with pub and no keys completes with
// its Ed25519 signature alone. Revoked kids and algorithms are ignored as if
// absent. Signatures of unknown algorithms, wrong sizes or unknown kids are
// ignored. When the trust set holds a witness entry that is not revoked, a
// root-class purpose needs a complete build set and a complete witness set;
// otherwise one complete set from any entry. On failure the Result still
// lists the sets that completed.
func Verify(trust []Entry, pol *Policy, purpose Purpose, msg []byte, sigs []Sig) (Result, error) {
	def := DefaultPolicy()
	base, ok := def.Require[purpose]
	if !ok {
		return Result{}, ErrPurpose
	}
	if pol == nil {
		pol = def
	}
	if len(sigs) > MaxSigs {
		return Result{}, ErrTooManySigs
	}
	revAlg := func(a string) bool { return slices.Contains(pol.Revoked.Algs, a) }
	revKid := func(k string) bool { return slices.Contains(pol.Revoked.Kids, k) }

	// A family is left while it has a registered, not verify-only algorithm
	// that is not revoked.
	algs := snapshot()
	known, live := map[string]bool{}, map[string]bool{}
	for _, a := range algs {
		known[a.Family] = true
		if !a.VerifyOnly && !revAlg(a.Name) {
			live[a.Family] = true
		}
	}
	var required []string
	for _, f := range append(slices.Clone(base), pol.Require[purpose]...) {
		if !known[f] {
			return Result{}, ErrUnknownFamily
		}
		if live[f] && !slices.Contains(required, f) {
			required = append(required, f)
		}
	}
	floor := 1
	if purpose.RootClass() {
		floor = 2
	}
	if len(required) < floor {
		return Result{}, ErrBelowFloor
	}

	kids := make(map[string]bool, len(trust))
	witness := false
	for i := range trust {
		e := &trust[i]
		if kids[e.KeyID] {
			return Result{}, ErrTrust
		}
		kids[e.KeyID] = true
		witness = witness || (e.role() == RoleWitness && !revKid(e.KeyID))
	}

	var res Result
	var haveBuild, haveWitness bool
	for i := range trust {
		e := &trust[i]
		if revKid(e.KeyID) || !complete(e, algs, revAlg, required, msg, sigs) {
			continue
		}
		res.Signers = append(res.Signers, Signer{KeyID: e.KeyID, Role: e.role()})
		if e.role() == RoleWitness {
			haveWitness = true
		} else {
			haveBuild = true
		}
	}
	ok = len(res.Signers) > 0
	if witness && purpose.RootClass() {
		ok = haveBuild && haveWitness
	}
	if !ok {
		return res, ErrNotVerified
	}
	return res, nil
}

// complete reports whether e's signer set completes (see Verify).
func complete(e *Entry, algs map[string]Alg, revAlg func(string) bool, required []string, msg []byte, sigs []Sig) bool {
	type held struct {
		alg string
		pub []byte
	}
	var keys []held
	if len(e.Pub) > 0 && !revAlg(AlgEd25519) {
		keys = append(keys, held{AlgEd25519, e.Pub})
	}
	for _, k := range e.Keys {
		if !revAlg(k.Alg) {
			keys = append(keys, held{k.Alg, k.Key})
		}
	}
	if len(keys) == 0 {
		return false
	}
	families := map[string]bool{}
	for _, k := range keys {
		a, ok := algs[k.alg]
		if !ok || !signed(e.KeyID, a, k.pub, msg, sigs) {
			return false // ratchet: a key present means its signature is required
		}
		families[a.Family] = true
	}
	if len(e.Keys) == 0 {
		return true // today's {kid,pub} entry: Ed25519 alone, every purpose
	}
	for _, f := range required {
		if !families[f] {
			return false
		}
	}
	return true
}

// signed reports whether sigs hold a valid signature by kid under a and pub.
func signed(kid string, a Alg, pub, msg []byte, sigs []Sig) bool {
	for _, s := range sigs {
		if s.KeyID == kid && s.Alg == a.Name && a.Verify(pub, msg, s.Sig) {
			return true
		}
	}
	return false
}
