package gostls_test

import (
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// fixturePassword is the password of the encrypted key fixtures, see
// testdata/privatekey/generate.sh.
const fixturePassword = "secret"

// readKeyFixture reads a file from testdata/privatekey.
func readKeyFixture(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := fs.ReadFile(os.DirFS(filepath.Join("testdata", "privatekey")), name)
	testutil.NoErr(tb, err, "read fixture "+name)

	return data
}

// keyFixtureDER returns the DER of the private key block in a plaintext
// fixture, skipping blocks such as "EC PARAMETERS".
func keyFixtureDER(tb testing.TB, name string) []byte {
	tb.Helper()

	rest := readKeyFixture(tb, name)

	for {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			tb.Fatalf("fixture %s: no private key block", name)

			return nil
		}

		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return block.Bytes
		}
	}
}

func TestDecryptPrivateKeyPEM_OpenSSLFixtures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		file     string
		ref      string
		password string
		format   gostls.PrivateKeyFormat
	}{
		// OpenSSL 3 defaults: PBKDF2-HMAC-SHA256, 2048 iterations, AES-256-CBC.
		{"rsa2048-genpkey-aes256.pem", "rsa2048-genpkey-aes256.ref.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa2048-pbes2-aes256-sha256.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		// Every HMAC-SHA PRF and AES key size, and DES-EDE3.
		{"p256-pbes2-aes128-sha1.pem", "p256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"p384-pbes2-aes192-sha224.pem", "p384.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa2048-pbes2-aes256-sha384.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"p256-pbes2-aes128-sha512-iter100000.pem", "p256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa2048-pbes2-des3-sha256.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		// scrypt instead of PBKDF2: OpenSSL's defaults (N = 2^14, r = 8, p = 1)
		// and other parameter sets, with AES and with a GOST cipher.
		{"p256-pbes2-scrypt-aes256.pem", "p256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa2048-pbes2-scrypt-aes256.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"p384-pbes2-scrypt-n4096-r8-p4-aes128.pem", "p384.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{
			"gost256-pbes2-scrypt-n1024-r1-p16-aes256.pem", "gost256.pk8.pem", fixturePassword,
			gostls.PrivateKeyFormatPKCS8,
		},
		{
			"gost512-pbes2-scrypt-kuznyechik-ctr-acpkm.pem", "gost512.pk8.pem", fixturePassword,
			gostls.PrivateKeyFormatPKCS8,
		},
		// The password is used as its UTF-8 bytes, as OpenSSL uses it.
		{"p384-pbes2-aes256-sha256-utf8pass.pem", "p384.pk8.pem", "пароль", gostls.PrivateKeyFormatPKCS8},
		// gost-engine: GOST 28147-89 CFB with each PRF and S-box it writes.
		{"gost256-genpkey-gost89.pem", "gost256-genpkey-gost89.ref.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"gost256-pbes2-gost89.pem", "gost256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"gost512-pbes2-gost89-streebog256.pem", "gost512.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"gost256-pbes2-gost89-gostr341194.pem", "gost256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"gost256-pbes2-gost89-cryptopro-a.pem", "gost256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		// gost-engine: Kuznyechik and Magma in CTR-ACPKM mode.
		{"gost256-pbes2-kuznyechik-ctr-acpkm.pem", "gost256.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"gost512-pbes2-magma-ctr-acpkm.pem", "gost512.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		// Plaintexts past the key-meshing boundaries: 1 KiB for CryptoPro
		// meshing and Magma ACPKM, 4 KiB for Kuznyechik ACPKM.
		{"rsa2048-pbes2-gost89.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa2048-pbes2-magma-ctr-acpkm.pem", "rsa2048.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		{"rsa8192-pbes2-kuznyechik-ctr-acpkm.pem", "rsa8192.pk8.pem", fixturePassword, gostls.PrivateKeyFormatPKCS8},
		// Legacy PEM encryption.
		{"rsa2048-legacy-aes128.pem", "rsa2048.pkcs1.pem", fixturePassword, gostls.PrivateKeyFormatPKCS1},
		{"p256-legacy-des3.pem", "p256.sec1.pem", fixturePassword, gostls.PrivateKeyFormatSEC1},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := readKeyFixture(t, tt.file)
			want := keyFixtureDER(t, tt.ref)

			// Act.
			der, format, err := gostls.DecryptPrivateKeyPEM(keyPEM, tt.password)

			// Assert.
			testutil.NoErr(t, err, "DecryptPrivateKeyPEM")
			testutil.Equal(t, format, tt.format, "format")
			testutil.EqualBytes(t, der, want, "decrypted DER")
		})
	}
}

func TestDecryptPrivateKeyPEM_TriesPasswordsInOrder(t *testing.T) {
	t.Parallel()

	for _, file := range []string{
		"rsa2048-pbes2-aes256-sha256.pem",
		"gost256-pbes2-gost89.pem",
		"gost256-pbes2-kuznyechik-ctr-acpkm.pem",
		"rsa2048-legacy-aes128.pem",
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := readKeyFixture(t, file)
			want, _, err := gostls.DecryptPrivateKeyPEM(keyPEM, fixturePassword)
			testutil.NoErr(t, err, "decrypt with the right password alone")

			// Act.
			der, _, err := gostls.DecryptPrivateKeyPEM(keyPEM, "wrong", "", "Secret", fixturePassword, "never-tried")

			// Assert.
			testutil.NoErr(t, err, "DecryptPrivateKeyPEM")
			testutil.EqualBytes(t, der, want, "decrypted DER")
		})
	}
}

func TestDecryptPrivateKeyPEM_IncorrectPassword(t *testing.T) {
	t.Parallel()

	passwords := []string{"wrong-password", "Secret", ""}

	for _, file := range []string{
		"rsa2048-pbes2-aes256-sha256.pem",
		"rsa2048-pbes2-des3-sha256.pem",
		"p256-pbes2-scrypt-aes256.pem",
		"gost256-pbes2-gost89.pem",
		"gost256-pbes2-kuznyechik-ctr-acpkm.pem",
		"gost512-pbes2-magma-ctr-acpkm.pem",
		"rsa2048-legacy-aes128.pem",
		"p256-legacy-des3.pem",
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := readKeyFixture(t, file)

			// Act.
			der, format, err := gostls.DecryptPrivateKeyPEM(keyPEM, passwords...)

			// Assert.
			testutil.ErrIs(t, err, gostls.ErrIncorrectPassword, "DecryptPrivateKeyPEM")
			testutil.Len(t, der, 0, "DER")
			testutil.Equal(t, format, 0, "format")

			for _, password := range passwords[:2] {
				if strings.Contains(err.Error(), password) {
					t.Errorf("error %q leaks the password %q", err, password)
				}
			}
		})
	}
}

func TestDecryptPrivateKeyPEM_EncryptedWithoutPassword(t *testing.T) {
	t.Parallel()

	// Arrange.
	keyPEM := readKeyFixture(t, "rsa2048-pbes2-aes256-sha256.pem")

	// Act.
	_, _, err := gostls.DecryptPrivateKeyPEM(keyPEM)

	// Assert.
	testutil.ErrIs(t, err, gostls.ErrIncorrectPassword, "DecryptPrivateKeyPEM")
	testutil.ErrContains(t, err, "no password", "DecryptPrivateKeyPEM")
}

func TestDecryptPrivateKeyPEM_UnencryptedPassesThrough(t *testing.T) {
	t.Parallel()

	tests := []struct {
		file   string
		format gostls.PrivateKeyFormat
	}{
		{"rsa2048.pk8.pem", gostls.PrivateKeyFormatPKCS8},
		{"gost256.pk8.pem", gostls.PrivateKeyFormatPKCS8},
		{"rsa2048.pkcs1.pem", gostls.PrivateKeyFormatPKCS1},
		// `openssl ecparam -genkey` puts an "EC PARAMETERS" block first.
		{"p256.sec1.pem", gostls.PrivateKeyFormatSEC1},
		{"p384.sec1.pem", gostls.PrivateKeyFormatSEC1},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := readKeyFixture(t, tt.file)

			// Act.
			der, format, err := gostls.DecryptPrivateKeyPEM(keyPEM, fixturePassword)

			// Assert.
			testutil.NoErr(t, err, "DecryptPrivateKeyPEM")
			testutil.Equal(t, format, tt.format, "format")
			testutil.EqualBytes(t, der, keyFixtureDER(t, tt.file), "DER")
		})
	}
}

func TestDecryptPrivateKeyPEM_NoPrivateKey(t *testing.T) {
	t.Parallel()

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})

	for name, input := range map[string][]byte{
		"empty":            nil,
		"not PEM":          []byte("-----BEGIN nothing"),
		"certificate only": certPEM,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Act.
			_, _, err := gostls.DecryptPrivateKeyPEM(input, fixturePassword)

			// Assert.
			testutil.WantErr(t, err, "DecryptPrivateKeyPEM")

			if errors.Is(err, gostls.ErrIncorrectPassword) {
				t.Errorf("err = %v; want an error other than ErrIncorrectPassword", err)
			}
		})
	}
}

func TestPrivateKeyFormat_String(t *testing.T) {
	t.Parallel()

	for format, want := range map[gostls.PrivateKeyFormat]string{
		gostls.PrivateKeyFormatPKCS8: "PKCS#8",
		gostls.PrivateKeyFormatPKCS1: "PKCS#1",
		gostls.PrivateKeyFormatSEC1:  "SEC1",
		0:                            "PrivateKeyFormat(0)",
	} {
		testutil.Equal(t, format.String(), want, "String")
	}
}
