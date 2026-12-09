//nolint:testpackage // white-box: tests unexported rootCAPool method on Config
package gostls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls/internal/testutil"
)

// selfSignedPEM generates a minimal self-signed certificate and returns it
// PEM-encoded as a []byte.
func selfSignedPEM(t *testing.T) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.NoErr(t, err, "generate key")

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	testutil.NoErr(t, err, "create certificate")

	var buf bytes.Buffer

	testutil.NoErr(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}), "pem encode")

	return buf.Bytes()
}

func TestConfig_RootCAPool_PEMOnly(t *testing.T) {
	t.Parallel()

	pemBlock := selfSignedPEM(t)
	cfg := &Config{RootCAPEMs: [][]byte{pemBlock}}

	pool, err := cfg.rootCAPool()
	testutil.NoErr(t, err, "rootCAPool()")

	if pool == nil {
		t.Fatal("expected non-nil pool")
	}
}

func TestConfig_RootCAPool_BothSetErrors(t *testing.T) {
	t.Parallel()

	pemBlock := selfSignedPEM(t)
	existing := x509.NewCertPool()
	cfg := &Config{
		RootCAs:    existing,
		RootCAPEMs: [][]byte{pemBlock},
	}

	_, err := cfg.rootCAPool()
	testutil.WantErr(t, err, "rootCAPool() with both RootCAs and RootCAPEMs set")
}

func TestConfig_RootCAPool_NeitherSetReturnsNil(t *testing.T) {
	t.Parallel()

	cfg := &Config{}

	pool, err := cfg.rootCAPool()
	testutil.NoErr(t, err, "rootCAPool()")

	if pool != nil {
		t.Fatal("expected nil pool when neither RootCAs nor RootCAPEMs is set")
	}
}

// TestGostCertsParam_NilSliceBecomesNilInterface guards the typed-nil pitfall:
// an unset Config.GOSTRoots ([]*x509gost.Certificate)(nil) must reach the
// any-typed handshake field as a genuine nil interface, so the "no GOST roots
// configured" check fires instead of seeing a non-nil interface wrapping nil.
func TestGostCertsParam_NilSliceBecomesNilInterface(t *testing.T) {
	t.Parallel()

	var unset []*x509gost.Certificate

	if got := gostCertsParam(unset); got != nil {
		t.Errorf("gostCertsParam(nil slice) = %v (%T), want nil interface", got, got)
	}
}

// TestGostCertsParam_NonNilPassesThrough confirms a populated slice is boxed
// unchanged and is observable as a non-nil interface.
func TestGostCertsParam_NonNilPassesThrough(t *testing.T) {
	t.Parallel()

	certs := []*x509gost.Certificate{{}, {}}

	got := gostCertsParam(certs)
	if got == nil {
		t.Fatal("gostCertsParam(non-nil slice) = nil interface, want non-nil")
	}

	boxed, ok := got.([]*x509gost.Certificate)
	testutil.Ok(t, ok, fmt.Sprintf("gostCertsParam type assertion to []*x509gost.Certificate (got %T)", got))

	testutil.Len(t, boxed, len(certs), "boxed slice")
}

// gostFixtureDER reads one of the handshake package's GOST certificate
// fixtures as DER.
func gostFixtureDER(t *testing.T, name string) []byte {
	t.Helper()

	//nolint:gosec // fixed fixture path under the module's testdata.
	pemBytes, err := os.ReadFile(filepath.Join("internal", "handshake", "testdata", "gostcerts", name))
	testutil.NoErr(t, err, "read "+name)

	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		t.Fatalf("%s is not PEM", name)
	}

	return blk.Bytes
}

// gostSignedRSAKeyCert builds a certificate with a GOST signature algorithm
// over an RSA key. crypto/x509 accepts it and x509gost does not, and such a
// client certificate has always been usable with its *rsa.PrivateKey. The
// signature is never checked here, so it is made with ECDSA and relabelled.
func gostSignedRSAKeyCert(t *testing.T) ([]byte, *rsa.PrivateKey) {
	t.Helper()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoErr(t, err, "generate RSA key")

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testutil.NoErr(t, err, "generate issuer key")

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "gost-signed-rsa-client"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, issuerKey)
	testutil.NoErr(t, err, "create certificate")

	// ecdsa-with-SHA256 and GOST R 34.10-2012-256 signature OIDs, both 8 content
	// bytes, so swapping them leaves every DER length intact.
	ecdsaOID := []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}
	gostOID := []byte{0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x03, 0x02}

	patched := bytes.ReplaceAll(der, ecdsaOID, gostOID)
	testutil.Equal(t, bytes.Count(patched, gostOID), 2, "patched signature OIDs")

	_, err = x509.ParseCertificate(patched)
	testutil.NoErr(t, err, "crypto/x509 must accept the fixture")

	_, err = x509gost.ParseCertificate(patched)
	testutil.WantErr(t, err, "x509gost must reject the fixture")

	return patched, rsaKey
}

// TestConfig_ClientCerts_KeyType checks which private keys a client
// certificate accepts. Only a GOST R 34.10-2012 256-bit leaf widens the rule
// to any crypto.Signer; every other leaf keeps the RSA/ECDSA rule.
func TestConfig_ClientCerts_KeyType(t *testing.T) {
	t.Parallel()

	_, signer, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoErr(t, err, "generate ed25519 key")

	blk, _ := pem.Decode(selfSignedPEM(t))
	ecdsaLeaf := blk.Bytes
	gost256Leaf := gostFixtureDER(t, "gost256_selfsigned.crt")
	gost512Leaf := gostFixtureDER(t, "gost512_selfsigned.crt")
	gostSignedRSALeaf, rsaKey := gostSignedRSAKeyCert(t)

	tests := []struct {
		name        string
		leaf        []byte
		key         crypto.PrivateKey
		wantErr     bool
		wantGOST256 bool
	}{
		{"GOST-256 leaf, any crypto.Signer", gost256Leaf, signer, false, true},
		{"GOST-256 leaf, not a crypto.Signer", gost256Leaf, struct{}{}, true, false},
		{"ECDSA leaf, other crypto.Signer", ecdsaLeaf, signer, true, false},
		{"GOST-signed RSA leaf, RSA key", gostSignedRSALeaf, rsaKey, false, false},
		{"GOST-512 leaf, crypto.Signer", gost512Leaf, signer, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &Config{Certificates: []Certificate{{Certificate: [][]byte{tt.leaf}, PrivateKey: tt.key}}}

			certs, err := cfg.clientCerts()
			if tt.wantErr {
				testutil.ErrIs(t, err, errCertUnsupportedKeyType, "clientCerts")

				return
			}

			testutil.NoErr(t, err, "clientCerts")
			testutil.Len(t, certs, 1, "client certificates")
			testutil.Equal(t, certs[0].GOST256, tt.wantGOST256, "GOST256")
		})
	}
}
