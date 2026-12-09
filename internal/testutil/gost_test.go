package testutil_test

import (
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"slices"
	"testing"

	gost "github.com/tarantool/go-gostcrypto"

	"github.com/tarantool/go-gostls/internal/testutil"
)

// TestGOSTSigner_Sign_VerifiesLikeX509gost checks the signer against the
// convention x509gost verifies certificates with: the hash reversed, the
// signature as produced. Interop tests and handshake tests both rely on it.
func TestGOSTSigner_Sign_VerifiesLikeX509gost(t *testing.T) {
	t.Parallel()

	curve, err := gost.CurveByOID(asn1.ObjectIdentifier{1, 2, 643, 2, 2, 35, 1})
	testutil.NoErr(t, err, "CurveByOID")

	prv, _, err := gost.GenerateEphemeralKey(curve, rand.Reader)
	testutil.NoErr(t, err, "GenerateEphemeralKey")

	signer, err := testutil.NewGOSTSigner(curve, prv)
	testutil.NoErr(t, err, "NewGOSTSigner")

	h := gost.NewStreebog256Hash()
	h.Write([]byte("message"))

	digest := h.Sum(nil)
	original := slices.Clone(digest)

	sig, err := signer.Sign(rand.Reader, digest, crypto.Hash(0))
	testutil.NoErr(t, err, "Sign")
	testutil.Len(t, sig, 64, "signature")
	testutil.EqualBytes(t, digest, original, "digest after Sign")

	pub, ok := signer.Public().([]byte)
	testutil.Ok(t, ok, "Public returns []byte")

	reversed := slices.Clone(digest)
	slices.Reverse(reversed)

	valid, err := gost.VerifyDigestOnCurve(curve, pub, reversed, sig)
	testutil.NoErr(t, err, "VerifyDigestOnCurve")
	testutil.Ok(t, valid, "signature verifies over the reversed digest")
}

// TestNewGOSTSigner_DegenerateKey checks that a key with no public point is
// rejected up front instead of producing signatures nothing can verify.
func TestNewGOSTSigner_DegenerateKey(t *testing.T) {
	t.Parallel()

	curve, err := gost.CurveByOID(asn1.ObjectIdentifier{1, 2, 643, 2, 2, 35, 1})
	testutil.NoErr(t, err, "CurveByOID")

	_, err = testutil.NewGOSTSigner(curve, make([]byte, 32))
	testutil.WantErr(t, err, "NewGOSTSigner with an all-zero key")
}
