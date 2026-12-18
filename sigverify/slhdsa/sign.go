package slhdsa

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"errors"
	"sync"
)

// PrivateKeySize is SK.seed || SK.prf || PK.seed || PK.root.
const PrivateKeySize = 4 * n

var (
	errKeySize = errors.New("slhdsa: private key must be 96 bytes")
	errKeyRoot = errors.New("slhdsa: private key PK.root does not match its seeds")
)

// PublicKey returns PK.seed || PK.root of a private key. It refuses a key
// whose PK.root is not the root of the top tree its seeds generate, so a
// published public key always matches what SignDeterministic signs with.
func PublicKey(priv []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, errKeySize
	}
	var auth [hp * n]byte
	root := xmssRoot(priv[:n], priv[2*n:3*n], d-1, 0, 0, auth[:])
	if !bytes.Equal(root[:], priv[3*n:]) {
		return nil, errKeyRoot
	}
	return bytes.Clone(priv[2*n:]), nil
}

// SignDeterministic signs msg with the pure SLH-DSA-SHA2-192s signature of
// FIPS 205 algorithms 22 and 23: empty context (M' = 0x00 0x00 || msg), and
// opt_rand = PK.seed, which makes the signature a function of the key and
// message alone. Verify accepts the result, and so does OpenSSL 3.5+ (pkeyutl
// -sign -rawin -pkeyopt deterministic:1) byte for byte. A wrong-size key or
// one whose PK.root does not match its seeds is refused.
//
// Signing is slow by design (about 3.6 million hashes); the 24 independent
// trees are built in parallel, so it is bounded by the largest of them.
func SignDeterministic(priv, msg []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, errKeySize
	}
	skSeed, skPrf, pkSeed, pkRoot := priv[:n], priv[n:2*n], priv[2*n:3*n], priv[3*n:]

	// Algorithm 21 with M' = 0x00 0x00 || msg and opt_rand = PK.seed.
	mac := hmac.New(sha512.New, skPrf)
	mac.Write(pkSeed)
	mac.Write([]byte{0, 0})
	mac.Write(msg)
	r := mac.Sum(nil)[:n]
	md, idxTree, idxLeaf := splitDigest(hmsg(r, pkSeed, pkRoot, []byte{0, 0}, msg))

	// The trees do not depend on the message, only on which ones the digest
	// picks, so build all of them at once: k FORS trees, d hypertree layers.
	var forsAd adrs
	forsAd.setTree(idxTree)
	forsAd.setTypeAndClear(forsTree)
	forsAd.setKeyPair(idxLeaf)
	var indices [k]uint32
	base2b(md, a, indices[:])

	var (
		forsSig  [k * (a + 1) * n]byte
		forsRoot [k * n]byte
		htRoot   [d][n]byte
		htAuth   [d][hp * n]byte
		trees    [d]uint64
		leaves   [d]uint32
	)
	trees[0], leaves[0] = idxTree, idxLeaf
	for j := 1; j < d; j++ {
		trees[j], leaves[j] = trees[j-1]>>hp, uint32(trees[j-1]&(1<<hp-1))
	}
	var wg sync.WaitGroup
	for i := range k {
		wg.Go(func() {
			sig := forsSig[i*(a+1)*n : (i+1)*(a+1)*n]
			forsTreeAuth(skSeed, pkSeed, forsAd, uint32(i), indices[i], sig, forsRoot[i*n:(i+1)*n])
		})
	}
	for j := range d {
		wg.Go(func() { htRoot[j] = xmssRoot(skSeed, pkSeed, uint32(j), trees[j], leaves[j], htAuth[j][:]) })
	}
	wg.Wait()

	// Layer d-1 is always tree 0, so its root is the public root: the key
	// check costs nothing beyond signing.
	if !bytes.Equal(htRoot[d-1][:], pkRoot) {
		return nil, errKeyRoot
	}

	s := newHasher(pkSeed)
	pkAd := forsAd
	pkAd.setTypeAndClear(forsRoots)
	pkAd.setKeyPair(idxLeaf)
	var node [n]byte
	s.T(&pkAd, forsRoot[:], node[:])

	sig := make([]byte, 0, SignatureSize)
	sig = append(append(sig, r...), forsSig[:]...)
	for j := range d {
		var ad adrs
		ad.setLayer(uint32(j))
		ad.setTree(trees[j])
		sig = s.wotsSign(skSeed, leaves[j], ad, node[:], sig)
		sig = append(sig, htAuth[j][:]...)
		node = htRoot[j]
	}
	return sig, nil
}

// prf is PRF(PK.seed, SK.seed, ADRS): the same hash as F with SK.seed as M1.
func (s *hasher) prf(x *adrs, skSeed, out []byte) { s.F(x, skSeed, out) }

// wotsSKGen writes the n-byte secret of chain i of key pair kp (algorithm 5's
// input, from wots_PKgen and wots_sign).
func (s *hasher) wotsSKGen(skSeed []byte, sk *adrs, i int, out []byte) {
	sk.setChain(uint32(i))
	s.prf(sk, skSeed, out)
}

// wotsPKGen is algorithm 6 for key pair kp of the tree in ad.
func (s *hasher) wotsPKGen(skSeed []byte, kp uint32, ad adrs, out []byte) {
	sk := ad
	sk.setTypeAndClear(wotsPRF)
	sk.setKeyPair(kp)
	ad.setTypeAndClear(wotsHash)
	ad.setKeyPair(kp)
	var tmp [wlen * n]byte
	for i := range wlen {
		node := tmp[i*n : (i+1)*n]
		s.wotsSKGen(skSeed, &sk, i, node)
		ad.setChain(uint32(i))
		s.chain(node, 0, w-1, &ad, node)
	}
	ad.setTypeAndClear(wotsPK)
	ad.setKeyPair(kp)
	s.T(&ad, tmp[:], out)
}

// wotsSign is algorithm 7; it appends the wlen*n signature bytes to dst.
func (s *hasher) wotsSign(skSeed []byte, kp uint32, ad adrs, msg, dst []byte) []byte {
	digits := wotsDigits(msg)
	sk := ad
	sk.setTypeAndClear(wotsPRF)
	sk.setKeyPair(kp)
	ad.setTypeAndClear(wotsHash)
	ad.setKeyPair(kp)
	for i := range wlen {
		var node [n]byte
		s.wotsSKGen(skSeed, &sk, i, node[:])
		ad.setChain(uint32(i))
		s.chain(node[:], 0, digits[i], &ad, node[:])
		dst = append(dst, node[:]...)
	}
	return dst
}

// reduce collapses level, 2^height nodes of n bytes, to its single root in
// place (the node at height z+1, local index q has global index
// treeOff<<(height-z-1) + q) and copies the sibling of leaf idx at every
// height to auth. ad must carry the layer, tree and type of the tree.
func (s *hasher) reduce(level []byte, height int, idx, treeOff uint32, ad *adrs, auth []byte) {
	for z := range height {
		sib := (idx >> z) ^ 1
		copy(auth[z*n:(z+1)*n], level[sib*n:(sib+1)*n])
		ad.setHeight(uint32(z + 1))
		base := treeOff << (height - z - 1)
		for q := range len(level) / n / 2 {
			ad.setIndex(base + uint32(q))
			s.H(ad, level[2*q*n:(2*q+1)*n], level[(2*q+1)*n:(2*q+2)*n], level[q*n:(q+1)*n])
		}
		level = level[:len(level)/2]
	}
}

// xmssRoot builds the XMSS tree at (layer, idxTree), returns its root and
// writes the authentication path of leaf idx to auth (algorithms 9 and 10).
func xmssRoot(skSeed, pkSeed []byte, layer uint32, idxTree uint64, idx uint32, auth []byte) (root [n]byte) {
	s := newHasher(pkSeed)
	var ad adrs
	ad.setLayer(layer)
	ad.setTree(idxTree)
	level := make([]byte, n<<hp)
	for i := range 1 << hp {
		s.wotsPKGen(skSeed, uint32(i), ad, level[i*n:(i+1)*n])
	}
	ad.setTypeAndClear(tree)
	s.reduce(level, hp, idx, 0, &ad, auth)
	copy(root[:], level)
	return root
}

// forsTreeAuth builds FORS tree i (algorithms 15 and 16): sig gets the secret
// of leaf idx then its authentication path, root the tree's root. ad is the
// FORS_TREE address of the chosen hypertree leaf.
func forsTreeAuth(skSeed, pkSeed []byte, ad adrs, i, idx uint32, sig, root []byte) {
	s := newHasher(pkSeed)
	sk := ad
	sk.setTypeAndClear(forsPRF)
	sk.setKeyPair(ad.keyPair())
	level := make([]byte, n<<a)
	for j := range uint32(1) << a {
		node := level[j*n : (j+1)*n]
		sk.setIndex(i<<a + j)
		s.prf(&sk, skSeed, node)
		if j == idx {
			copy(sig[:n], node)
		}
		ad.setHeight(0)
		ad.setIndex(i<<a + j)
		s.F(&ad, node, node)
	}
	s.reduce(level, a, idx, i, &ad, sig[n:])
	copy(root, level[:n])
}
