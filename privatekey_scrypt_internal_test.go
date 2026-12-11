package gostls

import (
	"testing"

	"golang.org/x/crypto/scrypt"

	"github.com/tarantool/go-gostls/internal/testutil"
)

// Parameters of the synthetic scrypt keys: small, so the tests stay fast.
const (
	testScryptN = 16
	testScryptR = 1
	testScryptP = 1
)

// scryptKDF writes an scrypt AlgorithmIdentifier; keyLength may be nil.
func scryptKDF(salt builderFunc, cost, blockSize, parallelism int64, extra ...builderFunc) builderFunc {
	elements := append([]builderFunc{salt, integer(cost), integer(blockSize), integer(parallelism)}, extra...)

	return algorithmIdentifier(oidScrypt, sequence(elements...))
}

func TestDecryptPrivateKeyPEM_SyntheticScrypt(t *testing.T) {
	t.Parallel()

	plaintext := testPKCS8(t)
	key, err := scrypt.Key([]byte(testPassword), testSalt(), testScryptN, testScryptR, testScryptP, aes128KeySize)
	testutil.NoErr(t, err, "scrypt")

	ciphertext := encryptAES128CBCWithKey(t, key, plaintext)
	salt := octetString(testSalt())

	tests := []struct {
		name    string
		kdf     builderFunc
		wantErr error // nil: decrypts to plaintext.
	}{
		{"no key length", scryptKDF(salt, testScryptN, testScryptR, testScryptP), nil},
		{
			"matching key length",
			scryptKDF(salt, testScryptN, testScryptR, testScryptP, integer(aes128KeySize)),
			nil,
		},
		{
			"key length does not match the cipher",
			scryptKDF(salt, testScryptN, testScryptR, testScryptP, integer(aes256KeySize)),
			errMalformedEncryptedKey,
		},
		{
			"trailing data",
			scryptKDF(salt, testScryptN, testScryptR, testScryptP, integer(aes128KeySize), asn1Null),
			errMalformedEncryptedKey,
		},
		{
			"no parallelization parameter",
			algorithmIdentifier(oidScrypt, sequence(salt, integer(testScryptN), integer(testScryptR))),
			errMalformedEncryptedKey,
		},
		{
			"salt of a wrong type",
			scryptKDF(integer(1), testScryptN, testScryptR, testScryptP),
			errMalformedEncryptedKey,
		},
		{"params not a SEQUENCE", algorithmIdentifier(oidScrypt, integer(1)), errMalformedEncryptedKey},
		{"N not a power of two", scryptKDF(salt, 1000, testScryptR, testScryptP), errMalformedEncryptedKey},
		{"N of 1", scryptKDF(salt, 1, testScryptR, testScryptP), errMalformedEncryptedKey},
		{"N of 0", scryptKDF(salt, 0, testScryptR, testScryptP), errMalformedEncryptedKey},
		{"r of 0", scryptKDF(salt, testScryptN, 0, testScryptP), errMalformedEncryptedKey},
		{"p of 0", scryptKDF(salt, testScryptN, testScryptR, 0), errMalformedEncryptedKey},
		{"negative p", scryptKDF(salt, testScryptN, testScryptR, -1), errMalformedEncryptedKey},
		// Over the caps: rejected before scrypt allocates anything.
		{"N over the work cap", scryptKDF(salt, maxScryptWork*2, 1, 1), errUnsupportedKeyEncryption},
		{"huge N", scryptKDF(salt, 1<<62, 1, 1), errUnsupportedKeyEncryption},
		{"r over the work cap", scryptKDF(salt, 1<<14, 1<<10, 1), errUnsupportedKeyEncryption},
		{"p over the work cap", scryptKDF(salt, 1<<14, 8, 65), errUnsupportedKeyEncryption},
		{"N·r over the memory cap", scryptKDF(salt, 1<<22, 1, 1), errUnsupportedKeyEncryption},
		{"r·p over the memory cap", scryptKDF(salt, 2, 1, 1<<22), errUnsupportedKeyEncryption},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := pbes2Key(t, tt.kdf, defaultScheme(), ciphertext)

			// Act.
			der, format, err := DecryptPrivateKeyPEM(keyPEM, "wrong", testPassword)

			// Assert.
			if tt.wantErr != nil {
				testutil.ErrIs(t, err, tt.wantErr, "DecryptPrivateKeyPEM")
				testutil.ErrNotIs(t, err, ErrIncorrectPassword, "DecryptPrivateKeyPEM")

				return
			}

			testutil.NoErr(t, err, "DecryptPrivateKeyPEM")
			testutil.Equal(t, format, PrivateKeyFormatPKCS8, "format")
			testutil.EqualBytes(t, der, plaintext, "DER")
		})
	}
}

func TestCheckScryptParams_Caps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                         string
		cost, blockSize, parallelism int64
		wantErr                      error // nil: accepted.
	}{
		{"OpenSSL defaults", 1 << 14, 8, 1, nil},
		{"N = 2^18, r = 8, p = 4: both caps exactly", 1 << 18, 8, 4, nil},
		{"N = 2^21, r = 1, p = 4", 1 << 21, 1, 4, nil},
		{"N = 2^19, r = 8: over the memory cap", 1 << 19, 8, 1, errUnsupportedKeyEncryption},
		{"N = 2^18, r = 8, p = 5: over the work cap", 1 << 18, 8, 5, errUnsupportedKeyEncryption},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkScryptParams(tt.cost, tt.blockSize, tt.parallelism)

			if tt.wantErr == nil {
				testutil.NoErr(t, err, "checkScryptParams")

				return
			}

			testutil.ErrIs(t, err, tt.wantErr, "checkScryptParams")
		})
	}
}
