package gostls_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// readPairFixture reads a file from testdata/keypair, or, for a name starting
// with "../privatekey/", from testdata/privatekey.
func readPairFixture(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := fs.ReadFile(os.DirFS("testdata"), filepath.ToSlash(filepath.Join("keypair", name)))
	testutil.NoErr(tb, err, "read fixture "+name)

	return data
}

// pairFixturePath returns the path of a file in testdata/keypair.
func pairFixturePath(name string) string {
	return filepath.Join("testdata", "keypair", name)
}

// firstCertDER returns the DER of the first CERTIFICATE block in a fixture.
func firstCertDER(tb testing.TB, name string) []byte {
	tb.Helper()

	block, _ := pem.Decode(readPairFixture(tb, name))
	if block == nil || block.Type != "CERTIFICATE" {
		tb.Fatalf("fixture %s: no CERTIFICATE block first", name)

		return nil
	}

	return block.Bytes
}

// equalKey reports whether two private keys are the same key.
func equalKey(a, b crypto.PrivateKey) bool {
	k, ok := a.(interface {
		Equal(x crypto.PrivateKey) bool
	})

	return ok && k.Equal(b)
}

// keyPairFixture is a certificate and the plaintext key it was issued for.
type keyPairFixture struct {
	cert string
	key  string
}

var (
	pairRSA2048 = keyPairFixture{"rsa2048.crt", "../privatekey/rsa2048.pk8.pem"}
	pairP256    = keyPairFixture{"p256.crt", "../privatekey/p256.pk8.pem"}
	pairP384    = keyPairFixture{"p384.crt", "../privatekey/p384.pk8.pem"}
	pairGOST256 = keyPairFixture{"gost256.crt", "../privatekey/gost256.pk8.pem"}
	pairGOST512 = keyPairFixture{"gost512.crt", "../privatekey/gost512.pk8.pem"}
)

func TestX509KeyPair_Plaintext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cert     string
		key      string
		wantType string
	}{
		{"RSA PKCS#8", "rsa2048.crt", "../privatekey/rsa2048.pk8.pem", "*rsa.PrivateKey"},
		{"RSA PKCS#1", "rsa2048.crt", "../privatekey/rsa2048.pkcs1.pem", "*rsa.PrivateKey"},
		{"P-256 PKCS#8", "p256.crt", "../privatekey/p256.pk8.pem", "*ecdsa.PrivateKey"},
		// `openssl ecparam -genkey` puts an "EC PARAMETERS" block first.
		{"P-256 SEC1", "p256.crt", "../privatekey/p256.sec1.pem", "*ecdsa.PrivateKey"},
		{"P-384 PKCS#8", "p384.crt", "../privatekey/p384.pk8.pem", "*ecdsa.PrivateKey"},
		{"P-384 SEC1", "p384.crt", "../privatekey/p384.sec1.pem", "*ecdsa.PrivateKey"},
		{"GOST 256 paramset A", "gost256.crt", "../privatekey/gost256.pk8.pem", "*x509gost.PrivateKey"},
		{"GOST 512 paramset A", "gost512.crt", "../privatekey/gost512.pk8.pem", "*x509gost.PrivateKey"},
		// Copied from go-gostcrypto. Paramset B is the CryptoPro-A curve.
		{"GOST 256 paramset B", "gost2012_256_b.crt", "gost2012_256_b.key", "*x509gost.PrivateKey"},
		{"GOST 512 paramset C", "gost2012_512_c.crt", "gost2012_512_c.key", "*x509gost.PrivateKey"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			certPEM := readPairFixture(t, tt.cert)
			keyPEM := readPairFixture(t, tt.key)
			wantDER := firstCertDER(t, tt.cert)

			// Act.
			cert, err := gostls.X509KeyPair(certPEM, keyPEM)

			// Assert.
			testutil.NoErr(t, err, "X509KeyPair")
			testutil.Len(t, cert.Certificate, 1, "chain")
			testutil.EqualBytes(t, cert.Certificate[0], wantDER, "leaf DER")
			testutil.Ok(t, cert.Leaf != nil, "Leaf is set")
			testutil.EqualBytes(t, cert.Leaf.Raw, wantDER, "Leaf.Raw")
			testutil.Equal(t, typeName(cert.PrivateKey), tt.wantType, "key type")
		})
	}
}

// typeName returns the name of the dynamic type of v, e.g. "*rsa.PrivateKey".
func typeName(v any) string {
	switch v.(type) {
	case *rsa.PrivateKey:
		return "*rsa.PrivateKey"
	case *ecdsa.PrivateKey:
		return "*ecdsa.PrivateKey"
	case *x509gost.PrivateKey:
		return "*x509gost.PrivateKey"
	default:
		return "other"
	}
}

func TestX509KeyPairWithPasswords_Encrypted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		key      string
		pair     keyPairFixture
		password string
	}{
		// PKCS#8 PBES2 the way OpenSSL 3 writes it by default.
		{"rsa2048-pbes2-aes256-sha256.pem", pairRSA2048, fixturePassword},
		{"rsa2048-pbes2-gost89.pem", pairRSA2048, fixturePassword},
		{"p256-pbes2-aes128-sha1.pem", pairP256, fixturePassword},
		{"p256-pbes2-scrypt-aes256.pem", pairP256, fixturePassword},
		{"p384-pbes2-aes192-sha224.pem", pairP384, fixturePassword},
		{"p384-pbes2-aes256-sha256-utf8pass.pem", pairP384, "пароль"},
		// The legacy PEM encryption of PKCS#1 and SEC1 keys.
		{"rsa2048-legacy-aes128.pem", pairRSA2048, fixturePassword},
		{"p256-legacy-des3.pem", pairP256, fixturePassword},
		// GOST keys encrypted the way gost-engine does it.
		{"gost256-pbes2-gost89.pem", pairGOST256, fixturePassword},
		{"gost256-pbes2-kuznyechik-ctr-acpkm.pem", pairGOST256, fixturePassword},
		{"gost512-pbes2-magma-ctr-acpkm.pem", pairGOST512, fixturePassword},
		{"gost512-pbes2-gost89-streebog256.pem", pairGOST512, fixturePassword},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			certPEM := readPairFixture(t, tt.pair.cert)
			keyPEM := readPairFixture(t, "../privatekey/"+tt.key)
			plain, err := gostls.X509KeyPair(certPEM, readPairFixture(t, tt.pair.key))
			testutil.NoErr(t, err, "X509KeyPair with the plaintext key")

			// Act.
			cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, "wrong", tt.password)

			// Assert.
			testutil.NoErr(t, err, "X509KeyPairWithPasswords")
			testutil.Ok(t, equalKey(cert.PrivateKey, plain.PrivateKey), "the decrypted key is the plaintext one")
			testutil.EqualBytes(t, cert.Leaf.Raw, plain.Leaf.Raw, "Leaf.Raw")
		})
	}
}

func TestX509KeyPairWithPasswords_PlaintextKey(t *testing.T) {
	t.Parallel()

	// Arrange.
	certPEM := readPairFixture(t, pairGOST256.cert)
	keyPEM := readPairFixture(t, pairGOST256.key)

	// Act.
	cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, fixturePassword)

	// Assert.
	testutil.NoErr(t, err, "X509KeyPairWithPasswords")
	testutil.Equal(t, typeName(cert.PrivateKey), "*x509gost.PrivateKey", "key type")
}

func TestX509KeyPairWithPasswords_IncorrectPassword(t *testing.T) {
	t.Parallel()

	tests := []struct {
		key       string
		cert      string
		passwords []string
	}{
		{"rsa2048-pbes2-aes256-sha256.pem", pairRSA2048.cert, []string{"wrong", "Secret"}},
		{"gost256-pbes2-gost89.pem", pairGOST256.cert, []string{"wrong"}},
		{"p256-legacy-des3.pem", pairP256.cert, []string{"wrong"}},
		{"gost512-pbes2-magma-ctr-acpkm.pem", pairGOST512.cert, nil},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			certPEM := readPairFixture(t, tt.cert)
			keyPEM := readPairFixture(t, "../privatekey/"+tt.key)

			// Act.
			cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, tt.passwords...)

			// Assert.
			testutil.ErrIs(t, err, gostls.ErrIncorrectPassword, "X509KeyPairWithPasswords")
			testutil.Len(t, cert.Certificate, 0, "chain")
		})
	}
}

func TestX509KeyPair_EncryptedKey(t *testing.T) {
	t.Parallel()

	// Arrange.
	certPEM := readPairFixture(t, pairRSA2048.cert)
	keyPEM := readPairFixture(t, "../privatekey/rsa2048-pbes2-aes256-sha256.pem")

	// Act.
	_, err := gostls.X509KeyPair(certPEM, keyPEM)

	// Assert.
	testutil.ErrIs(t, err, gostls.ErrIncorrectPassword, "X509KeyPair")
	testutil.ErrContains(t, err, "X509KeyPairWithPasswords", "X509KeyPair")
}

func TestLoadX509KeyPair_EncryptedKey(t *testing.T) {
	t.Parallel()

	// Arrange.
	certFile := pairFixturePath(pairGOST256.cert)
	keyFile := filepath.Join("testdata", "privatekey", "gost256-pbes2-gost89.pem")

	// Act.
	_, err := gostls.LoadX509KeyPair(certFile, keyFile)

	// Assert.
	testutil.ErrIs(t, err, gostls.ErrIncorrectPassword, "LoadX509KeyPair")
	testutil.ErrContains(t, err, "X509KeyPairWithPasswords", "LoadX509KeyPair")
}

func TestX509KeyPair_Mismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cert string
		key  string
		want string
	}{
		{
			"another RSA key", pairRSA2048.cert, "../privatekey/rsa2048-genpkey-aes256.ref.pem",
			"tls: private key does not match public key",
		},
		{"another curve", pairP256.cert, pairP384.key, "tls: private key does not match public key"},
		{"another GOST key", pairGOST256.cert, "gost2012_256_b.key", "tls: private key does not match public key"},
		{"another GOST size", pairGOST256.cert, pairGOST512.key, "tls: private key does not match public key"},
		{"ECDSA key, RSA cert", pairRSA2048.cert, pairP256.key, "tls: private key type does not match public key type"},
		{"RSA key, ECDSA cert", pairP256.cert, pairRSA2048.key, "tls: private key type does not match public key type"},
		{"GOST key, RSA cert", pairRSA2048.cert, pairGOST256.key, "private key type does not match public key type"},
		{"RSA key, GOST cert", pairGOST256.cert, pairRSA2048.key, "private key type does not match public key type"},
		{
			"GOST key, Ed448 cert", "ed448.crt", pairGOST256.key,
			"tls: unsupported certificate public key algorithm",
		},
		{
			"GOST key, Ed25519 cert", "ed25519.crt", pairGOST256.key,
			"tls: private key type does not match public key type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			certPEM := readPairFixture(t, tt.cert)
			keyPEM := readPairFixture(t, tt.key)

			// Act.
			cert, err := gostls.X509KeyPair(certPEM, keyPEM)

			// Assert.
			testutil.ErrContains(t, err, tt.want, "X509KeyPair")
			testutil.Ok(t, cert.PrivateKey == nil, "no key on failure")
		})
	}
}

// TestX509KeyPair_GOSTCurveAlias pairs a GOST key and a certificate that name
// one curve by two OIDs: CryptoPro-A and TC26 256-bit paramSetB are the same
// curve, so the key still matches the certificate.
func TestX509KeyPair_GOSTCurveAlias(t *testing.T) {
	t.Parallel()

	// Arrange.
	certPEM := readPairFixture(t, pairGOST256.cert)

	var info gostPKCS8

	block, _ := pem.Decode(readPairFixture(t, pairGOST256.key))
	_, err := asn1.Unmarshal(block.Bytes, &info)
	testutil.NoErr(t, err, "parse the PKCS#8 fixture")
	testutil.Ok(t, info.Algo.Params.Curve.Equal(cryptoProA), "the fixture names the curve CryptoPro-A")

	info.Algo.Params.Curve = x509gost.OIDParamTC26_256B

	der := testutil.Must(asn1.Marshal(info))
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	// Act.
	cert, err := gostls.X509KeyPair(certPEM, keyPEM)

	// Assert.
	testutil.NoErr(t, err, "X509KeyPair")

	key, ok := cert.PrivateKey.(*x509gost.PrivateKey)
	testutil.Ok(t, ok, "key type")

	pub, ok := key.Public().(*x509gost.PublicKey)
	testutil.Ok(t, ok, "public key type")
	testutil.Ok(t, pub.CurveOID.Equal(x509gost.OIDParamTC26_256B), "the key keeps its own curve OID")
}

// cryptoProA is id-GostR3410-2001-CryptoPro-A-ParamSet.
var cryptoProA = asn1.ObjectIdentifier{1, 2, 643, 2, 2, 35, 1}

// gostPKCS8 is a PKCS#8 PrivateKeyInfo of a GOST R 34.10-2012 key.
type gostPKCS8 struct {
	Version int
	Algo    struct {
		Algorithm asn1.ObjectIdentifier
		Params    struct {
			Curve  asn1.ObjectIdentifier
			Digest asn1.ObjectIdentifier
		}
	}
	PrivateKey []byte
}

func TestX509KeyPair_Chain(t *testing.T) {
	t.Parallel()

	leafDER := firstCertDER(t, "p256.crt")
	intDER := firstCertDER(t, "int.crt")
	keyPEM := readPairFixture(t, pairP256.key)
	chainPEM := readPairFixture(t, "p256-chain.crt")

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
	}{
		{"leaf and intermediate", chainPEM, keyPEM},
		{
			// Blocks other than CERTIFICATE are skipped.
			"other blocks in between",
			concat(
				readPairFixture(t, "p256.crt"),
				pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x00}}),
				readPairFixture(t, "int.crt"),
			),
			keyPEM,
		},
		// One file with the chain and the key, passed as both arguments.
		{"one file", concat(chainPEM, keyPEM), concat(chainPEM, keyPEM)},
		{"key first", concat(keyPEM, chainPEM), concat(keyPEM, chainPEM)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			cert, err := gostls.X509KeyPair(tt.certPEM, tt.keyPEM)

			// Assert.
			testutil.NoErr(t, err, "X509KeyPair")
			testutil.Len(t, cert.Certificate, 2, "chain")
			testutil.EqualBytes(t, cert.Certificate[0], leafDER, "chain[0]")
			testutil.EqualBytes(t, cert.Certificate[1], intDER, "chain[1]")
			testutil.EqualBytes(t, cert.Leaf.Raw, leafDER, "Leaf.Raw")
		})
	}
}

// concat returns the concatenation of parts.
func concat(parts ...[]byte) []byte {
	var out []byte

	for _, p := range parts {
		out = append(out, p...)
	}

	return out
}

func TestX509KeyPair_InputErrors(t *testing.T) {
	t.Parallel()

	certPEM := readPairFixture(t, pairP256.cert)
	keyPEM := readPairFixture(t, pairP256.key)
	ecParams := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x00}})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})
	badKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x00}})
	badGOSTKey := gostPKCS8WithBadScalar()

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		want    string
	}{
		{"no certificate PEM", []byte("not PEM"), keyPEM, "failed to find any PEM data in certificate input"},
		{"no certificate block", ecParams, keyPEM, "failed to find certificate PEM data in certificate input"},
		{"inputs switched", keyPEM, certPEM, "PEM inputs may have been switched"},
		{"key input holds a certificate", certPEM, certPEM, "found a certificate rather than a key"},
		{"no key PEM", certPEM, nil, "no PRIVATE KEY PEM block found"},
		{"malformed certificate", badCert, keyPEM, "tls: failed to parse certificate"},
		{"malformed key", certPEM, badKey, "tls: failed to parse PKCS#8 private key"},
		{"malformed GOST key", certPEM, badGOSTKey, "tls: failed to parse PKCS#8 private key"},
		{
			"unsupported key PEM type", certPEM,
			pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{0x30, 0x00}}),
			"unsupported PEM block type",
		},
		{"Ed25519 key", readPairFixture(t, "ed25519.crt"), readPairFixture(t, "ed25519.key"), "ed25519.PrivateKey"},
		{
			"GOST R 34.10-2001 key", readPairFixture(t, "gost2001_a.crt"), readPairFixture(t, "gost2001_a.key"),
			"GOST R 34.10-2001 private keys are not supported",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			cert, err := gostls.X509KeyPair(tt.certPEM, tt.keyPEM)

			// Assert.
			testutil.ErrContains(t, err, tt.want, "X509KeyPair")
			testutil.ErrNotIs(t, err, gostls.ErrIncorrectPassword, "X509KeyPair")
			testutil.Len(t, cert.Certificate, 0, "chain")
		})
	}
}

// gostPKCS8WithBadScalar returns a PEM PKCS#8 GOST R 34.10-2012 256-bit key
// whose private key is an empty OCTET STRING.
func gostPKCS8WithBadScalar() []byte {
	der := []byte{
		0x30, 0x26, // PrivateKeyInfo.
		0x02, 0x01, 0x00, // Version 0.
		0x30, 0x1f, // AlgorithmIdentifier.
		0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01, // GOST R 34.10-2012 256-bit.
		0x30, 0x13, // Parameters.
		0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01, // CryptoPro-A.
		0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x02, // Streebog-256.
		0x04, 0x00, // Empty private key.
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestLoadX509KeyPair(t *testing.T) {
	t.Parallel()

	// Arrange.
	certFile := pairFixturePath("p256-chain.crt")
	keyFile := filepath.Join("testdata", "privatekey", "p256.sec1.pem")

	// Act.
	cert, err := gostls.LoadX509KeyPair(certFile, keyFile)

	// Assert.
	testutil.NoErr(t, err, "LoadX509KeyPair")
	testutil.Len(t, cert.Certificate, 2, "chain")
	testutil.Equal(t, cert.Leaf.Subject.CommonName, "p256 client", "leaf subject")
	testutil.Equal(t, typeName(cert.PrivateKey), "*ecdsa.PrivateKey", "key type")
}

func TestLoadX509KeyPair_MissingFile(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing.pem")

	tests := []struct {
		name     string
		certFile string
		keyFile  string
		want     string
	}{
		{"certificate", missing, pairFixturePath("gost2012_256_b.key"), "tls: read certificate"},
		{"key", pairFixturePath("gost2012_256_b.crt"), missing, "tls: read private key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			_, err := gostls.LoadX509KeyPair(tt.certFile, tt.keyFile)

			// Assert.
			testutil.ErrIs(t, err, fs.ErrNotExist, "LoadX509KeyPair")
			testutil.ErrContains(t, err, tt.want, "LoadX509KeyPair")
		})
	}
}

// TestX509KeyPair_MutualTLS authenticates to a crypto/tls server that requires
// and verifies a client certificate, with the pair X509KeyPair loads. The
// server trusts only the root CA, so the intermediate has to come from the
// chain the client sends.
func TestX509KeyPair_MutualTLS(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	tests := []struct {
		name      string
		key       string
		passwords []string
		wantCN    string
	}{
		{"RSA", "../privatekey/rsa2048.pkcs1.pem", nil, "rsa2048 client"},
		{"RSA encrypted", "../privatekey/rsa2048-pbes2-aes256-sha256.pem", []string{fixturePassword}, "rsa2048 client"},
		{"P-256", "../privatekey/p256.sec1.pem", nil, "p256 client"},
		{"P-384", "../privatekey/p384-pbes2-aes192-sha224.pem", []string{fixturePassword}, "p384 client"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			leaf := tt.wantCN[:len(tt.wantCN)-len(" client")]
			certPEM := concat(readPairFixture(t, leaf+".crt"), readPairFixture(t, "int.crt"))

			cert, err := gostls.X509KeyPairWithPasswords(certPEM, readPairFixture(t, tt.key), tt.passwords...)
			testutil.NoErr(t, err, "X509KeyPairWithPasswords")

			addr, peerCN := startClientAuthServer(t)

			d := &gostls.Dialer{Config: &gostls.Config{
				RootCAs:      rootCAsForTest(t),
				ServerName:   "test.example.com",
				Certificates: []gostls.Certificate{cert},
			}}

			// Act.
			conn, err := d.DialContext(context.Background(), "tcp", addr)

			// Assert.
			testutil.NoErr(t, err, "DialContext")

			_ = conn.Close()

			testutil.Equal(t, <-peerCN, tt.wantCN, "client certificate the server verified")
		})
	}
}

// startClientAuthServer starts a crypto/tls TLS 1.2 server that requires a
// client certificate issued under testdata/keypair/ca.crt. It accepts one
// connection and sends the common name of the verified client certificate,
// or the handshake error, on the returned channel.
func startClientAuthServer(t *testing.T) (addr string, peerCN <-chan string) {
	t.Helper()

	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(readPairFixture(t, "ca.crt")) {
		t.Fatal("failed to add ca.crt to the client CA pool")
	}

	// G402 reads MaxVersion as "too low", but pinning it is the point: the
	// client under test speaks TLS 1.2 only.
	cfg := &tls.Config{ //nolint:gosec
		Certificates: []tls.Certificate{{Certificate: [][]byte{testServerCertDER}, PrivateKey: testServerKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	testutil.NoErr(t, err, "listen")
	t.Cleanup(func() { _ = ln.Close() })

	result := make(chan string, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			result <- "accept: " + err.Error()

			return
		}

		defer func() { _ = conn.Close() }()

		srv := tls.Server(conn, cfg)

		err = srv.HandshakeContext(context.Background())
		if err != nil {
			result <- "handshake: " + err.Error()

			return
		}

		chains := srv.ConnectionState().VerifiedChains
		if len(chains) == 0 {
			result <- "no verified chain"

			return
		}

		result <- chains[0][0].Subject.CommonName
	}()

	return ln.Addr().String(), result
}
