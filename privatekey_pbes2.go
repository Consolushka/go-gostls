package gostls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // DES-EDE3-CBC only decrypts keys `openssl pkcs8 -v2 des3` wrote.
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // HMAC-SHA1 is the PBKDF2 default PRF (RFC 8018) and OpenSSL 1.x wrote it.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"fmt"
	"hash"
	"strings"

	gost "github.com/tarantool/go-gostcrypto"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Caps on the PBKDF2 iteration count of an encrypted key.
//
// The count comes from the key file, and every password costs one full PBKDF2
// run, so without a cap a crafted key could stall the caller for hours. OpenSSL
// writes 2048 by default.
const (
	// maxPBKDF2Iterations applies to the HMAC-SHA PRFs. It is well above the
	// highest current recommendation (OWASP: 1,300,000 for HMAC-SHA1) and
	// costs a few seconds per password.
	maxPBKDF2Iterations = 10_000_000
	// maxPBKDF2IterationsGOST applies to the GOST HMACs, whose pure-Go hashes
	// are a hundred times slower than SHA-256: at this cap a password costs
	// about 15 seconds with HMAC-Streebog. It is still 50 times the OpenSSL
	// default.
	maxPBKDF2IterationsGOST = 100_000
)

// Object identifiers of the password-based encryption schemes, in dotted form.
// They are compared as strings so that no package-level slice is needed.
const (
	oidPBES2  = "1.2.840.113549.1.5.13"  // RFC 8018 appendix A.4.
	oidPBKDF2 = "1.2.840.113549.1.5.12"  // RFC 8018 appendix A.2.
	oidScrypt = "1.3.6.1.4.1.11591.4.11" // RFC 7914 section 7.

	// The PBES1 schemes (RFC 8018 appendix A.3) and the PKCS#12 ones
	// (RFC 7292 appendix C) share these prefixes.
	oidPrefixPBES1     = "1.2.840.113549.1.5."
	oidPrefixPKCS12PBE = "1.2.840.113549.1.12.1."

	oidHMACWithSHA1     = "1.2.840.113549.2.7"
	oidHMACWithSHA224   = "1.2.840.113549.2.8"
	oidHMACWithSHA256   = "1.2.840.113549.2.9"
	oidHMACWithSHA384   = "1.2.840.113549.2.10"
	oidHMACWithSHA512   = "1.2.840.113549.2.11"
	oidHMACStreebog256  = "1.2.643.7.1.1.4.1" // RFC 7836 section 4.1.
	oidHMACStreebog512  = "1.2.643.7.1.1.4.2"
	oidHMACGOSTR3411_94 = "1.2.643.2.2.10" // RFC 4357 section 10.4.
	oidAES128CBC        = "2.16.840.1.101.3.4.1.2"
	oidAES192CBC        = "2.16.840.1.101.3.4.1.22"
	oidAES256CBC        = "2.16.840.1.101.3.4.1.42"
	oidDESEDE3CBC       = "1.2.840.113549.3.7"
)

// Key sizes of the PBES2 ciphers, in bytes.
const (
	aes128KeySize  = 16
	aes192KeySize  = 24
	aes256KeySize  = 32
	desEDE3KeySize = 24
)

// pbes2Params is a parsed PBES2-params structure.
type pbes2Params struct {
	// deriveKey runs the key derivation function, PBKDF2 or scrypt, and
	// returns a key of cipher.keySize bytes.
	deriveKey func(password string) ([]byte, error)
	cipher    keyCipher
}

// keyCipher is the encryption scheme of a PBES2 key, with its parameters
// already parsed.
type keyCipher struct {
	// keySize is the key length PBKDF2 has to derive.
	keySize int
	// decrypt decrypts the encrypted key with the derived key. It returns
	// errWrongKey when the plaintext shows the key was wrong, as bad padding
	// does.
	decrypt func(key, ciphertext []byte) ([]byte, error)
}

// decryptPKCS8 decrypts a PKCS#8 EncryptedPrivateKeyInfo (RFC 5208 section 6)
// and returns the PrivateKeyInfo DER inside.
func decryptPKCS8(der []byte, passwords []string) ([]byte, error) {
	input := cryptobyte.String(der)

	var (
		info, algorithm, encrypted cryptobyte.String
		oid                        asn1.ObjectIdentifier
	)

	if !input.ReadASN1(&info, cbasn1.SEQUENCE) || !input.Empty() ||
		!info.ReadASN1(&algorithm, cbasn1.SEQUENCE) ||
		!info.ReadASN1(&encrypted, cbasn1.OCTET_STRING) || !info.Empty() ||
		!algorithm.ReadASN1ObjectIdentifier(&oid) {
		return nil, fmt.Errorf("%w: invalid EncryptedPrivateKeyInfo", errMalformedEncryptedKey)
	}

	params, err := parsePBES2(oid.String(), algorithm)
	if err != nil {
		return nil, err
	}

	return tryPasswords(passwords, func(password string) ([]byte, error) {
		key, err := params.deriveKey(password)
		if err != nil {
			return nil, err
		}

		plaintext, err := params.cipher.decrypt(key, encrypted)
		if err != nil {
			return nil, err
		}

		if !isPlausibleKeyDER(plaintext, PrivateKeyFormatPKCS8) {
			return nil, errWrongKey
		}

		return plaintext, nil
	})
}

// parsePBES2 checks that the encryption algorithm is PBES2 and parses its
// parameters.
func parsePBES2(oid string, params cryptobyte.String) (*pbes2Params, error) {
	switch {
	case oid == oidPBES2:
	case strings.HasPrefix(oid, oidPrefixPBES1), strings.HasPrefix(oid, oidPrefixPKCS12PBE):
		return nil, fmt.Errorf("%w: PBES1 or PKCS#12 scheme %s; re-encrypt the key with PBES2",
			errUnsupportedKeyEncryption, oid)
	default:
		return nil, fmt.Errorf("%w: scheme %s", errUnsupportedKeyEncryption, oid)
	}

	var (
		seq, kdf, scheme cryptobyte.String
		kdfOID           asn1.ObjectIdentifier
	)

	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() ||
		!seq.ReadASN1(&kdf, cbasn1.SEQUENCE) || !seq.ReadASN1(&scheme, cbasn1.SEQUENCE) || !seq.Empty() ||
		!kdf.ReadASN1ObjectIdentifier(&kdfOID) {
		return nil, fmt.Errorf("%w: invalid PBES2-params", errMalformedEncryptedKey)
	}

	var parseKDF func(params cryptobyte.String, keySize int) (func(password string) ([]byte, error), error)

	switch kdfOID.String() {
	case oidPBKDF2:
		parseKDF = parsePBKDF2
	case oidScrypt:
		parseKDF = parseScrypt
	default:
		return nil, fmt.Errorf("%w: key derivation function %s", errUnsupportedKeyEncryption, kdfOID)
	}

	keyCipher, err := parseKeyCipher(scheme)
	if err != nil {
		return nil, err
	}

	deriveKey, err := parseKDF(kdf, keyCipher.keySize)
	if err != nil {
		return nil, err
	}

	return &pbes2Params{deriveKey: deriveKey, cipher: keyCipher}, nil
}

// parsePBKDF2 parses PBKDF2-params (RFC 8018 appendix A.2) and returns the
// key derivation for a key of keySize bytes.
func parsePBKDF2(params cryptobyte.String, keySize int) (func(password string) ([]byte, error), error) {
	var (
		seq, salt  cryptobyte.String
		iterations int64
	)

	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() {
		return nil, fmt.Errorf("%w: invalid PBKDF2-params", errMalformedEncryptedKey)
	}

	// Peek first: a failed ReadASN1 still consumes the element.
	if seq.PeekASN1Tag(cbasn1.SEQUENCE) {
		return nil, fmt.Errorf("%w: PBKDF2 salt from otherSource", errUnsupportedKeyEncryption)
	}

	if !seq.ReadASN1(&salt, cbasn1.OCTET_STRING) {
		return nil, fmt.Errorf("%w: invalid PBKDF2 salt", errMalformedEncryptedKey)
	}

	if !seq.ReadASN1Integer(&iterations) || iterations < 1 {
		return nil, fmt.Errorf("%w: invalid PBKDF2 iteration count", errMalformedEncryptedKey)
	}

	if seq.PeekASN1Tag(cbasn1.INTEGER) {
		var keyLength int64

		if !seq.ReadASN1Integer(&keyLength) || keyLength != int64(keySize) {
			return nil, fmt.Errorf("%w: PBKDF2 key length does not match the cipher", errMalformedEncryptedKey)
		}
	}

	prf := prfHMACSHA1()

	if seq.PeekASN1Tag(cbasn1.SEQUENCE) {
		var err error

		prf, err = parsePRF(&seq)
		if err != nil {
			return nil, err
		}
	}

	if !seq.Empty() {
		return nil, fmt.Errorf("%w: trailing data in PBKDF2-params", errMalformedEncryptedKey)
	}

	if iterations > int64(prf.maxIterations) {
		return nil, fmt.Errorf("%w: PBKDF2 iteration count %d exceeds the limit of %d",
			errUnsupportedKeyEncryption, iterations, prf.maxIterations)
	}

	return func(password string) ([]byte, error) {
		key, err := pbkdf2.Key(prf.newHash, password, salt, int(iterations), keySize)
		if err != nil {
			return nil, fmt.Errorf("tls: private key: PBKDF2: %w", err)
		}

		return key, nil
	}, nil
}

// pbkdf2PRF is a PBKDF2 pseudorandom function: HMAC over newHash.
type pbkdf2PRF struct {
	newHash func() hash.Hash
	// maxIterations caps the iteration count, see maxPBKDF2Iterations.
	maxIterations int
}

// prfHMACSHA1 returns HMAC-SHA1, the default PBKDF2 PRF (RFC 8018
// appendix A.2).
func prfHMACSHA1() pbkdf2PRF {
	return pbkdf2PRF{
		newHash:       sha1.New,
		maxIterations: maxPBKDF2Iterations,
	}
}

// parsePRF reads the PBKDF2 prf AlgorithmIdentifier.
func parsePRF(input *cryptobyte.String) (pbkdf2PRF, error) {
	var (
		algorithm cryptobyte.String
		oid       asn1.ObjectIdentifier
	)

	if !input.ReadASN1(&algorithm, cbasn1.SEQUENCE) || !algorithm.ReadASN1ObjectIdentifier(&oid) {
		return pbkdf2PRF{}, fmt.Errorf("%w: invalid PBKDF2 PRF", errMalformedEncryptedKey)
	}

	// The parameters are NULL, which may also be left out.
	if !algorithm.Empty() && (!algorithm.SkipASN1(cbasn1.NULL) || !algorithm.Empty()) {
		return pbkdf2PRF{}, fmt.Errorf("%w: invalid PBKDF2 PRF parameters", errMalformedEncryptedKey)
	}

	switch oid.String() {
	case oidHMACWithSHA1:
		return prfHMACSHA1(), nil
	case oidHMACWithSHA224:
		return pbkdf2PRF{newHash: sha256.New224, maxIterations: maxPBKDF2Iterations}, nil
	case oidHMACWithSHA256:
		return pbkdf2PRF{newHash: sha256.New, maxIterations: maxPBKDF2Iterations}, nil
	case oidHMACWithSHA384:
		return pbkdf2PRF{newHash: sha512.New384, maxIterations: maxPBKDF2Iterations}, nil
	case oidHMACWithSHA512:
		return pbkdf2PRF{newHash: sha512.New, maxIterations: maxPBKDF2Iterations}, nil
	case oidHMACStreebog256:
		return pbkdf2PRF{newHash: gost.NewStreebog256Hash, maxIterations: maxPBKDF2IterationsGOST}, nil
	case oidHMACStreebog512:
		return pbkdf2PRF{newHash: gost.NewStreebog512Hash, maxIterations: maxPBKDF2IterationsGOST}, nil
	case oidHMACGOSTR3411_94:
		return pbkdf2PRF{newHash: gost.NewGOSTR341194CryptoProHash, maxIterations: maxPBKDF2IterationsGOST}, nil
	default:
		return pbkdf2PRF{}, fmt.Errorf("%w: PBKDF2 PRF %s", errUnsupportedKeyEncryption, oid)
	}
}

// parseKeyCipher parses the PBES2 encryptionScheme AlgorithmIdentifier.
func parseKeyCipher(algorithm cryptobyte.String) (keyCipher, error) {
	var oid asn1.ObjectIdentifier

	if !algorithm.ReadASN1ObjectIdentifier(&oid) {
		return keyCipher{}, fmt.Errorf("%w: invalid PBES2 encryption scheme", errMalformedEncryptedKey)
	}

	// What remains of algorithm is the parameters field.
	switch oid.String() {
	case oidAES128CBC:
		return newCBCKeyCipher(algorithm, aes128KeySize, aes.BlockSize, aes.NewCipher)
	case oidAES192CBC:
		return newCBCKeyCipher(algorithm, aes192KeySize, aes.BlockSize, aes.NewCipher)
	case oidAES256CBC:
		return newCBCKeyCipher(algorithm, aes256KeySize, aes.BlockSize, aes.NewCipher)
	case oidDESEDE3CBC:
		return newCBCKeyCipher(algorithm, desEDE3KeySize, des.BlockSize, des.NewTripleDESCipher)
	case oidGOST28147:
		return newGOST28147KeyCipher(algorithm)
	case oidKuznyechikCTRACPKM:
		return newCTRACPKMKeyCipher(algorithm, kuznyechikUKMSize, gost.KuznyechikBlockSize,
			kuznyechikACPKMSection, gost.NewKuznyechikCipher)
	case oidMagmaCTRACPKM:
		return newCTRACPKMKeyCipher(algorithm, magmaUKMSize, gost.MagmaBlockSize,
			magmaACPKMSection, gost.NewMagmaCipher)
	default:
		return keyCipher{}, fmt.Errorf("%w: cipher %s", errUnsupportedKeyEncryption, oid)
	}
}

// newCBCKeyCipher builds a CBC cipher whose parameters are the IV as an OCTET
// STRING, as for AES (RFC 3565) and DES-EDE3 (RFC 8018 appendix B.2.2).
func newCBCKeyCipher(
	params cryptobyte.String,
	keySize, blockSize int,
	newBlock func(key []byte) (cipher.Block, error),
) (keyCipher, error) {
	var iv cryptobyte.String

	if !params.ReadASN1(&iv, cbasn1.OCTET_STRING) || !params.Empty() || len(iv) != blockSize {
		return keyCipher{}, fmt.Errorf("%w: invalid CBC IV", errMalformedEncryptedKey)
	}

	decrypt := func(key, ciphertext []byte) ([]byte, error) {
		if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
			return nil, fmt.Errorf("%w: encrypted key is not a whole number of blocks", errMalformedEncryptedKey)
		}

		block, err := newBlock(key)
		if err != nil {
			return nil, fmt.Errorf("tls: private key: %w", err)
		}

		plaintext := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

		return removePadding(plaintext, blockSize)
	}

	return keyCipher{keySize: keySize, decrypt: decrypt}, nil
}

// removePadding strips the RFC 8018 section 6.1.1 (PKCS#7) padding. Bad
// padding means the key was wrong.
func removePadding(plaintext []byte, blockSize int) ([]byte, error) {
	padLen := int(plaintext[len(plaintext)-1])
	if padLen == 0 || padLen > blockSize {
		return nil, errWrongKey
	}

	for _, b := range plaintext[len(plaintext)-padLen:] {
		if int(b) != padLen {
			return nil, errWrongKey
		}
	}

	return plaintext[:len(plaintext)-padLen], nil
}
