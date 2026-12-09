package testutil

import (
	"crypto"
	"fmt"
	"io"
	"slices"

	gost "github.com/tarantool/go-gostcrypto"
)

// GOSTSigner is a GOST R 34.10-2012 private key that signs the way gostls
// expects a caller's key to: it takes the hash as hash.Hash.Sum returns it and
// returns the signature in X.509 form, s || r. It lives here because both the
// handshake tests and the interop tests need it, and a _test.go helper cannot
// be shared between packages.
type GOSTSigner struct {
	curve *gost.Curve
	prv   []byte
	pub   []byte
}

// NewGOSTSigner wraps the little-endian private key prv on curve.
func NewGOSTSigner(curve *gost.Curve, prv []byte) (*GOSTSigner, error) {
	pub, err := gost.PublicKeyRawFromPrivate(curve, prv)
	if err != nil {
		return nil, fmt.Errorf("testutil: GOST public key: %w", err)
	}

	return &GOSTSigner{curve: curve, prv: prv, pub: pub}, nil
}

// Public returns the public key as []byte, LE(X) || LE(Y) — the form
// x509gost.Certificate.PubKeyRaw and gost.VerifyDigestOnCurve use.
func (s *GOSTSigner) Public() crypto.PublicKey { return s.pub }

// Sign signs digest. The signing primitive reads the hash as a big-endian
// number while GOST R 34.10 treats it as little-endian, so the digest is
// reversed first, exactly as x509gost reverses it when it verifies a
// certificate.
func (s *GOSTSigner) Sign(rnd io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	le := slices.Clone(digest)
	slices.Reverse(le)

	sig, err := gost.SignDigestOnCurve(s.curve, s.prv, le, rnd)
	if err != nil {
		return nil, fmt.Errorf("testutil: GOST sign: %w", err)
	}

	return sig, nil
}
