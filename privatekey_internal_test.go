package gostls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/tarantool/go-gostls/internal/testutil"
)

// Defaults of the synthetic PBES2 keys built by pbes2Key.
const (
	testPassword   = "secret"
	testIterations = 16
)

// builderFunc writes one ASN.1 element into a cryptobyte.Builder.
type builderFunc = func(b *cryptobyte.Builder)

// algorithmIdentifier writes an AlgorithmIdentifier; params may be nil.
func algorithmIdentifier(oid string, params builderFunc) builderFunc {
	return func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(mustOID(oid))

			if params != nil {
				params(b)
			}
		})
	}
}

// mustOID parses a dotted OID; the test inputs are constants.
func mustOID(dotted string) asn1.ObjectIdentifier {
	var oid asn1.ObjectIdentifier

	for part := range strings.SplitSeq(dotted, ".") {
		oid = append(oid, testutil.Must(strconv.Atoi(part)))
	}

	return oid
}

// octetString writes an OCTET STRING.
func octetString(data []byte) builderFunc {
	return func(b *cryptobyte.Builder) { b.AddASN1OctetString(data) }
}

// asn1Null writes NULL.
func asn1Null(b *cryptobyte.Builder) { b.AddASN1NULL() }

// rawBytes writes bytes as they are, e.g. trailing junk.
func rawBytes(data []byte) builderFunc {
	return func(b *cryptobyte.Builder) { b.AddBytes(data) }
}

// sequence writes a SEQUENCE of the given elements.
func sequence(elements ...builderFunc) builderFunc {
	return func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, element := range elements {
				element(b)
			}
		})
	}
}

// integer writes an INTEGER.
func integer(v int64) builderFunc {
	return func(b *cryptobyte.Builder) { b.AddASN1Int64(v) }
}

// testSalt and testIV are the fixed salt and IV of the synthetic keys.
func testSalt() []byte { return []byte("saltsalt") }
func testIV() []byte   { return bytes.Repeat([]byte{0x42}, aes.BlockSize) }

// pbkdf2Params writes PBKDF2-params with the given fields; nil leaves an
// optional field out.
func pbkdf2Params(salt builderFunc, iterations int64, keyLength, prf builderFunc) builderFunc {
	elements := []builderFunc{salt, integer(iterations)}

	if keyLength != nil {
		elements = append(elements, keyLength)
	}

	if prf != nil {
		elements = append(elements, prf)
	}

	return sequence(elements...)
}

// defaultKDF is PBKDF2 with HMAC-SHA256, as OpenSSL writes it.
func defaultKDF() builderFunc {
	return algorithmIdentifier(oidPBKDF2, pbkdf2Params(octetString(testSalt()), testIterations, nil,
		algorithmIdentifier(oidHMACWithSHA256, asn1Null)))
}

// defaultScheme is AES-128-CBC with testIV.
func defaultScheme() builderFunc {
	return algorithmIdentifier(oidAES128CBC, octetString(testIV()))
}

// encryptAES128CBC derives the AES-128 key from testPassword with PBKDF2 over
// newHash and encrypts plaintext with PKCS#7 padding.
func encryptAES128CBC(tb testing.TB, plaintext []byte, useSHA256 bool) []byte {
	tb.Helper()

	newHash := prfHMACSHA1().newHash
	if useSHA256 {
		newHash = sha256.New
	}

	key, err := pbkdf2.Key(newHash, testPassword, testSalt(), testIterations, aes128KeySize)
	testutil.NoErr(tb, err, "pbkdf2")

	return encryptAES128CBCWithKey(tb, key, plaintext)
}

// encryptAES128CBCWithKey encrypts plaintext with AES-128-CBC, testIV and
// PKCS#7 padding.
func encryptAES128CBCWithKey(tb testing.TB, key, plaintext []byte) []byte {
	tb.Helper()

	block, err := aes.NewCipher(key)
	testutil.NoErr(tb, err, "aes")

	padLen := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(bytes.Clone(plaintext), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, testIV()).CryptBlocks(ciphertext, padded)

	return ciphertext
}

// pbes2Key builds an "ENCRYPTED PRIVATE KEY" PEM from its parts.
func pbes2Key(tb testing.TB, kdf, scheme builderFunc, ciphertext []byte) []byte {
	tb.Helper()

	info := sequence(
		algorithmIdentifier(oidPBES2, sequence(kdf, scheme)),
		octetString(ciphertext),
	)

	return encodeKeyPEM(tb, info)
}

// encodeKeyPEM serialises element and wraps it in an "ENCRYPTED PRIVATE KEY"
// PEM block.
func encodeKeyPEM(tb testing.TB, element builderFunc) []byte {
	tb.Helper()

	var b cryptobyte.Builder

	element(&b)

	der, err := b.Bytes()
	testutil.NoErr(tb, err, "build DER")

	return pem.EncodeToMemory(&pem.Block{Type: pemTypeEncryptedPKCS8, Bytes: der})
}

// testPKCS8 returns an unencrypted PKCS#8 key to encrypt.
func testPKCS8(tb testing.TB) []byte {
	tb.Helper()

	block, _ := pem.Decode(readTestdata(tb, "p256.pk8.pem"))
	if block == nil {
		tb.Fatal("fixture p256.pk8.pem: no PEM block")

		return nil
	}

	return block.Bytes
}

func TestDecryptPrivateKeyPEM_SyntheticPBES2(t *testing.T) {
	t.Parallel()

	plaintext := testPKCS8(t)
	ciphertext := encryptAES128CBC(t, plaintext, true)
	ciphertextSHA1 := encryptAES128CBC(t, plaintext, false)
	salt := octetString(testSalt())
	sha256PRF := algorithmIdentifier(oidHMACWithSHA256, asn1Null)
	kdf := func(params builderFunc) builderFunc { return algorithmIdentifier(oidPBKDF2, params) }

	tests := []struct {
		name       string
		kdf        builderFunc
		scheme     builderFunc
		ciphertext []byte
		wantErr    error // nil: decrypts to plaintext.
	}{
		{
			name:       "defaults",
			kdf:        defaultKDF(),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
		},
		{
			name:       "PRF left out means HMAC-SHA1",
			kdf:        kdf(pbkdf2Params(salt, testIterations, nil, nil)),
			scheme:     defaultScheme(),
			ciphertext: ciphertextSHA1,
		},
		{
			name:       "PRF without NULL parameters",
			kdf:        kdf(pbkdf2Params(salt, testIterations, nil, algorithmIdentifier(oidHMACWithSHA1, nil))),
			scheme:     defaultScheme(),
			ciphertext: ciphertextSHA1,
		},
		{
			name:       "matching key length",
			kdf:        kdf(pbkdf2Params(salt, testIterations, integer(aes128KeySize), sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
		},
		{
			name:       "key length does not match the cipher",
			kdf:        kdf(pbkdf2Params(salt, testIterations, integer(aes256KeySize), sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "iteration count above the cap",
			kdf:        kdf(pbkdf2Params(salt, maxPBKDF2Iterations+1, nil, sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name: "iteration count above the GOST cap",
			kdf: kdf(pbkdf2Params(salt, maxPBKDF2IterationsGOST+1, nil,
				algorithmIdentifier(oidHMACStreebog512, asn1Null))),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name:       "zero iterations",
			kdf:        kdf(pbkdf2Params(salt, 0, nil, sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "salt from otherSource",
			kdf:        kdf(pbkdf2Params(algorithmIdentifier("1.2.3.4", nil), testIterations, nil, sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name:       "salt of a wrong type",
			kdf:        kdf(pbkdf2Params(integer(1), testIterations, nil, sha256PRF)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name: "unknown PRF",
			kdf: kdf(pbkdf2Params(salt, testIterations, nil,
				algorithmIdentifier("1.2.840.113549.2.5", asn1Null))),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name: "PRF with parameters",
			kdf: kdf(pbkdf2Params(salt, testIterations, nil,
				algorithmIdentifier(oidHMACWithSHA256, integer(1)))),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "PRF without OID",
			kdf:        kdf(pbkdf2Params(salt, testIterations, nil, sequence())),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "trailing data in PBKDF2-params",
			kdf:        kdf(pbkdf2Params(salt, testIterations, nil, sequence(sha256PRF, asn1Null))),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "PBKDF2-params not a SEQUENCE",
			kdf:        kdf(integer(1)),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "unknown key derivation function",
			kdf:        algorithmIdentifier("1.2.3.4", nil),
			scheme:     defaultScheme(),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name:       "unknown cipher",
			kdf:        defaultKDF(),
			scheme:     algorithmIdentifier("1.2.3.4", octetString(testIV())),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name:       "cipher without OID",
			kdf:        defaultKDF(),
			scheme:     sequence(),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "short CBC IV",
			kdf:        defaultKDF(),
			scheme:     algorithmIdentifier(oidAES128CBC, octetString(testIV()[:8])),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "ciphertext not a whole number of blocks",
			kdf:        defaultKDF(),
			scheme:     defaultScheme(),
			ciphertext: ciphertext[:len(ciphertext)-1],
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "empty ciphertext",
			kdf:        defaultKDF(),
			scheme:     defaultScheme(),
			ciphertext: nil,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name: "GOST 28147-89 with a short IV",
			kdf:  defaultKDF(),
			scheme: algorithmIdentifier(oidGOST28147,
				sequence(octetString(make([]byte, 7)), asn1OID(oidGOST28147ParamSetZ))),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name: "GOST 28147-89 with an unknown parameter set",
			kdf:  defaultKDF(),
			scheme: algorithmIdentifier(oidGOST28147,
				sequence(octetString(make([]byte, 8)), asn1OID("1.2.643.2.2.31.0"))),
			ciphertext: ciphertext,
			wantErr:    errUnsupportedKeyEncryption,
		},
		{
			name:       "Kuznyechik CTR-ACPKM with a short UKM",
			kdf:        defaultKDF(),
			scheme:     algorithmIdentifier(oidKuznyechikCTRACPKM, sequence(octetString(make([]byte, 8)))),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
		{
			name:       "Magma CTR-ACPKM without parameters",
			kdf:        defaultKDF(),
			scheme:     algorithmIdentifier(oidMagmaCTRACPKM, nil),
			ciphertext: ciphertext,
			wantErr:    errMalformedEncryptedKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := pbes2Key(t, tt.kdf, tt.scheme, tt.ciphertext)

			// Act.
			der, format, err := DecryptPrivateKeyPEM(keyPEM, testPassword)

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

// asn1OID writes an OBJECT IDENTIFIER.
func asn1OID(oid string) builderFunc {
	return func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(mustOID(oid)) }
}

func TestDecryptPrivateKeyPEM_PaddedNonKeyIsIncorrectPassword(t *testing.T) {
	t.Parallel()

	// Arrange: the padding is right, but the plaintext is no PrivateKeyInfo.
	notAKey := []byte("this is not a private key at all")
	keyPEM := pbes2Key(t, defaultKDF(), defaultScheme(), encryptAES128CBC(t, notAKey, true))

	// Act.
	_, _, err := DecryptPrivateKeyPEM(keyPEM, testPassword)

	// Assert.
	testutil.ErrIs(t, err, ErrIncorrectPassword, "DecryptPrivateKeyPEM")
}

func TestDecryptPrivateKeyPEM_MalformedEncryptedPrivateKeyInfo(t *testing.T) {
	t.Parallel()

	junk := []byte{1}
	pbes2 := func(params builderFunc) builderFunc {
		return sequence(algorithmIdentifier(oidPBES2, params), octetString(junk))
	}

	tests := map[string]builderFunc{
		"not a SEQUENCE":     integer(1),
		"trailing data":      sequence(defaultScheme(), octetString(nil), asn1Null),
		"no encrypted data":  sequence(algorithmIdentifier(oidPBES2, nil)),
		"no algorithm OID":   sequence(sequence(), octetString(nil)),
		"PBES2 no params":    pbes2(nil),
		"PBES2 short params": pbes2(sequence(defaultKDF())),
		"PBES2 KDF no OID":   pbes2(sequence(sequence(), defaultScheme())),
		"junk after the key": func(b *cryptobyte.Builder) {
			sequence(defaultScheme(), octetString(nil))(b)
			rawBytes(junk)(b)
		},
	}

	for name, info := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := encodeKeyPEM(t, info)

			// Act.
			_, _, err := DecryptPrivateKeyPEM(keyPEM, testPassword)

			// Assert.
			testutil.ErrIs(t, err, errMalformedEncryptedKey, "DecryptPrivateKeyPEM")
		})
	}
}

func TestDecryptPrivateKeyPEM_UnsupportedScheme(t *testing.T) {
	t.Parallel()

	tests := map[string][]byte{
		// OpenSSL fixtures: `pkcs8 -v1 PBE-SHA1-3DES` and GOST 28147-89 with
		// a parameter set go-gostcrypto has no S-box for.
		"PKCS#12 PBE":     readTestdata(t, "p256-pbes1-sha1-3des.pem"),
		"CryptoPro B":     readTestdata(t, "gost256-pbes2-gost89-cryptopro-b.pem"),
		"PBES1":           encryptedWith(t, "1.2.840.113549.1.5.3"), // pbeWithMD5AndDES-CBC.
		"unknown scheme":  encryptedWith(t, "1.2.3.4"),
		"unknown PEM key": pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{0x30, 0x00}}),
	}

	for name, keyPEM := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Act: the right password does not help.
			_, _, err := DecryptPrivateKeyPEM(keyPEM, testPassword)

			// Assert.
			testutil.WantErr(t, err, "DecryptPrivateKeyPEM")
			testutil.ErrNotIs(t, err, ErrIncorrectPassword, "DecryptPrivateKeyPEM")

			if !errorIsAny(err, errUnsupportedKeyEncryption, errUnsupportedKeyPEMType) {
				t.Errorf("err = %v; want an unsupported-encryption or unsupported-type error", err)
			}
		})
	}
}

// encryptedWith builds an EncryptedPrivateKeyInfo with the given scheme OID
// and no parameters.
func encryptedWith(tb testing.TB, oid string) []byte {
	tb.Helper()

	return encodeKeyPEM(tb, sequence(algorithmIdentifier(oid, nil), octetString(nil)))
}

// errorIsAny reports whether err matches any of targets.
func errorIsAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}

	return false
}

// readTestdata reads a file from testdata/privatekey.
func readTestdata(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := fs.ReadFile(os.DirFS(filepath.Join("testdata", "privatekey")), name)
	testutil.NoErr(tb, err, "read fixture "+name)

	return data
}

func TestDecryptPrivateKeyPEM_NoPrivateKeyBlock(t *testing.T) {
	t.Parallel()

	// Arrange.
	input := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})

	// Act.
	_, _, err := DecryptPrivateKeyPEM(input)

	// Assert.
	testutil.ErrIs(t, err, errNoPrivateKeyPEM, "DecryptPrivateKeyPEM")
}

func TestDecryptPrivateKeyPEM_LegacyMalformedHeader(t *testing.T) {
	t.Parallel()

	for name, dekInfo := range map[string]string{
		"unknown cipher": "CAMELLIA-128-CBC,00112233445566778899AABBCCDDEEFF",
		"bad IV":         "AES-128-CBC,zz",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			keyPEM := pem.EncodeToMemory(&pem.Block{
				Type:    pemTypePKCS1,
				Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": dekInfo},
				Bytes:   make([]byte, aes.BlockSize),
			})

			// Act.
			_, _, err := DecryptPrivateKeyPEM(keyPEM, testPassword)

			// Assert.
			testutil.ErrIs(t, err, errMalformedEncryptedKey, "DecryptPrivateKeyPEM")
		})
	}
}

func TestRemovePadding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		plaintext []byte
		want      []byte // nil: errWrongKey.
	}{
		{"one byte", []byte{1, 2, 3, 1}, []byte{1, 2, 3}},
		{"whole block", []byte{4, 4, 4, 4}, []byte{}},
		{"zero", []byte{1, 2, 3, 0}, nil},
		{"longer than a block", []byte{5, 5, 5, 5}, nil},
		{"inconsistent", []byte{1, 2, 3, 2}, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			got, err := removePadding(tt.plaintext, 4)

			// Assert.
			if tt.want == nil {
				testutil.ErrIs(t, err, errWrongKey, "removePadding")

				return
			}

			testutil.NoErr(t, err, "removePadding")
			testutil.EqualBytes(t, got, tt.want, "unpadded")
		})
	}
}

func TestIsPlausibleKeyDER(t *testing.T) {
	t.Parallel()

	pkcs8 := testPKCS8(t)
	versionOnly := []byte{0x30, 0x03, 0x02, 0x01, 0x00}

	tests := []struct {
		name   string
		der    []byte
		format PrivateKeyFormat
		want   bool
	}{
		{"PKCS#8", pkcs8, PrivateKeyFormatPKCS8, true},
		{"PKCS#8 with trailing data", append(bytes.Clone(pkcs8), 0), PrivateKeyFormatPKCS8, false},
		{"PKCS#8 version only", versionOnly, PrivateKeyFormatPKCS8, false},
		{"SEC1 version only", versionOnly, PrivateKeyFormatSEC1, true},
		{"no version", []byte{0x30, 0x02, 0x05, 0x00}, PrivateKeyFormatPKCS1, false},
		{"not a SEQUENCE", []byte{0x02, 0x01, 0x00}, PrivateKeyFormatPKCS1, false},
		{"empty", nil, PrivateKeyFormatPKCS1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testutil.Equal(t, isPlausibleKeyDER(tt.der, tt.format), tt.want, "isPlausibleKeyDER")
		})
	}
}
