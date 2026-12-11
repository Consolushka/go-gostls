package gostls

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ErrIncorrectPassword is returned by DecryptPrivateKeyPEM when the key is
// encrypted and none of the supplied passwords decrypts it, including when no
// password is supplied at all. Check for it with errors.Is. The error text
// never includes a password.
var ErrIncorrectPassword = errors.New("tls: private key: incorrect password")

// Sentinel errors for static err113 compliance.
var (
	// errNoPrivateKeyPEM is returned when the input holds no private key PEM
	// block.
	errNoPrivateKeyPEM = errors.New("tls: private key: no PRIVATE KEY PEM block found")
	// errUnsupportedKeyPEMType is wrapped with the PEM type of a private key
	// block this package does not know, such as "DSA PRIVATE KEY".
	errUnsupportedKeyPEMType = errors.New("tls: private key: unsupported PEM block type")
	// errUnsupportedKeyEncryption is wrapped with the name or OID of a key
	// encryption scheme, key derivation function, PRF or cipher that is
	// recognised as valid but not implemented.
	errUnsupportedKeyEncryption = errors.New("tls: private key: unsupported encryption")
	// errMalformedEncryptedKey is wrapped with what is wrong with the
	// structure of an encrypted private key.
	errMalformedEncryptedKey = errors.New("tls: private key: malformed encrypted key")
	// errWrongKey marks a single failed decryption attempt: bad padding or a
	// plaintext that is not a private key structure. It never leaves the
	// package; when every password fails, ErrIncorrectPassword is returned.
	errWrongKey = errors.New("tls: private key: decryption failed")
)

// PrivateKeyFormat is the encoding of a private key in DER, which tells the
// caller which parser to hand it to.
type PrivateKeyFormat int

// Private key encodings returned by DecryptPrivateKeyPEM.
const (
	// PrivateKeyFormatPKCS8 is a PKCS#8 PrivateKeyInfo (RFC 5208), the PEM type
	// "PRIVATE KEY". It holds an RSA, ECDSA, Ed25519 or GOST R 34.10 key; parse
	// it with x509.ParsePKCS8PrivateKey or, for GOST keys, with x509gost.
	PrivateKeyFormatPKCS8 PrivateKeyFormat = iota + 1
	// PrivateKeyFormatPKCS1 is a PKCS#1 RSAPrivateKey (RFC 8017), the PEM type
	// "RSA PRIVATE KEY"; parse it with x509.ParsePKCS1PrivateKey.
	PrivateKeyFormatPKCS1
	// PrivateKeyFormatSEC1 is a SEC 1 ECPrivateKey (RFC 5915), the PEM type
	// "EC PRIVATE KEY"; parse it with x509.ParseECPrivateKey.
	PrivateKeyFormatSEC1
)

// String returns the name of the format, e.g. "PKCS#8".
func (f PrivateKeyFormat) String() string {
	switch f {
	case PrivateKeyFormatPKCS8:
		return "PKCS#8"
	case PrivateKeyFormatPKCS1:
		return "PKCS#1"
	case PrivateKeyFormatSEC1:
		return "SEC1"
	default:
		return fmt.Sprintf("PrivateKeyFormat(%d)", int(f))
	}
}

// PEM block types of private keys.
const (
	pemTypePKCS8          = "PRIVATE KEY"
	pemTypeEncryptedPKCS8 = "ENCRYPTED PRIVATE KEY"
	pemTypePKCS1          = "RSA PRIVATE KEY"
	pemTypeSEC1           = "EC PRIVATE KEY"
)

// DecryptPrivateKeyPEM finds the first private key in keyPEM, decrypts it if
// it is encrypted, and returns its DER encoding and format.
//
// Blocks that are not private keys, such as the "EC PARAMETERS" block
// `openssl ecparam -genkey` writes or a certificate, are skipped, as
// crypto/tls.X509KeyPair skips them. An unencrypted key is returned as it is,
// whatever passwords are given.
//
// An encrypted key is decrypted with each password in turn, and the first one
// that yields a well-formed private key wins — the way OpenSSL-based programs
// try a configured password and then every line of a password file. A password
// is used exactly as given: its bytes are the PBKDF2 password, and nothing is
// trimmed. If none of them fits, the error wraps ErrIncorrectPassword.
//
// Two encryptions are understood:
//
//   - PKCS#8 "ENCRYPTED PRIVATE KEY" with PBES2 (RFC 8018). The key is
//     derived with PBKDF2 over HMAC-SHA1, -SHA224, -SHA256, -SHA384 or
//     -SHA512, or with scrypt (RFC 7914, `openssl pkcs8 -topk8 -scrypt`), and
//     encrypted with AES-128/192/256-CBC or DES-EDE3-CBC. OpenSSL 3 writes
//     PBKDF2-HMAC-SHA256 with AES-256-CBC by default (`openssl genpkey
//     -aes256`, `openssl pkcs8 -topk8`). The GOST forms gost-engine writes are
//     understood too: GOST 28147-89 in CFB mode with CryptoPro key meshing
//     (TC26 Z and CryptoPro A parameter sets) and Kuznyechik or Magma in
//     CTR-ACPKM mode, with PBKDF2 over HMAC-Streebog-256, HMAC-Streebog-512 or
//     HMAC-GOST R 34.11-94 as well as the HMAC-SHA PRFs.
//
//     The cost of the key derivation is bounded, so a crafted key cannot keep
//     the caller busy for hours or exhaust its memory: PBKDF2 iteration counts
//     above 10,000,000 (100,000 with the GOST HMACs, whose hashes are much
//     slower) are rejected, and so are scrypt parameters with N·r·p above 2^23
//     or a buffer above 256 MiB (N·r or r·p above 2^21). OpenSSL writes 2048
//     iterations, and N = 2^14, r = 8, p = 1 for scrypt.
//
//   - The legacy OpenSSL PEM encryption ("Proc-Type: 4,ENCRYPTED" with a
//     "DEK-Info" header), still written by `openssl ec -aes256`,
//     `openssl rsa -aes256 -traditional` and OpenSSL 1.x. It derives the key
//     with a single MD5 round, so it protects the key poorly; it is accepted
//     only so that such keys keep working, and should be re-encrypted with
//     `openssl pkcs8 -topk8`.
//
// PBES1 and the PKCS#12 password-based schemes are not supported.
//
// The format of the result follows the PEM type: "PRIVATE KEY" and
// "ENCRYPTED PRIVATE KEY" give PrivateKeyFormatPKCS8, "RSA PRIVATE KEY" gives
// PrivateKeyFormatPKCS1, and "EC PRIVATE KEY" gives PrivateKeyFormatSEC1. The
// key itself is not parsed; pass the DER to the parser the format names.
func DecryptPrivateKeyPEM(keyPEM []byte, passwords ...string) (der []byte, format PrivateKeyFormat, err error) {
	block, format, err := findPrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, 0, err
	}

	switch {
	case block.Type == pemTypeEncryptedPKCS8:
		der, err = decryptPKCS8(block.Bytes, passwords)
	case x509.IsEncryptedPEMBlock(block): //nolint:staticcheck // Legacy keys are accepted for compatibility, see above.
		der, err = decryptLegacyPEM(block, format, passwords)
	default:
		der = block.Bytes
	}

	if err != nil {
		return nil, 0, err
	}

	return der, format, nil
}

// findPrivateKeyPEM returns the first private key block in keyPEM and the
// format its type implies.
func findPrivateKeyPEM(keyPEM []byte) (*pem.Block, PrivateKeyFormat, error) {
	for rest := keyPEM; ; {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, 0, errNoPrivateKeyPEM
		}

		switch block.Type {
		case pemTypePKCS8, pemTypeEncryptedPKCS8:
			return block, PrivateKeyFormatPKCS8, nil
		case pemTypePKCS1:
			return block, PrivateKeyFormatPKCS1, nil
		case pemTypeSEC1:
			return block, PrivateKeyFormatSEC1, nil
		}

		if strings.HasSuffix(block.Type, " PRIVATE KEY") {
			return nil, 0, fmt.Errorf("%w %q", errUnsupportedKeyPEMType, block.Type)
		}
	}
}

// decryptLegacyPEM decrypts a block with the legacy OpenSSL PEM encryption.
func decryptLegacyPEM(block *pem.Block, format PrivateKeyFormat, passwords []string) ([]byte, error) {
	return tryPasswords(passwords, func(password string) ([]byte, error) {
		//nolint:staticcheck // Legacy keys are accepted for compatibility, see DecryptPrivateKeyPEM.
		der, err := x509.DecryptPEMBlock(block, []byte(password))

		switch {
		case errors.Is(err, x509.IncorrectPasswordError):
			return nil, errWrongKey
		case err != nil:
			// An unknown DEK-Info cipher or a malformed header: no password
			// will fix it.
			return nil, fmt.Errorf("%w: %w", errMalformedEncryptedKey, err)
		}

		// The padding check passes for about one wrong password in 256, so
		// the structure is checked as well.
		if !isPlausibleKeyDER(der, format) {
			return nil, errWrongKey
		}

		return der, nil
	})
}

// tryPasswords calls decrypt with each password in turn and returns the first
// result. errWrongKey moves on to the next password; any other error stops the
// search, since it means the key cannot be decrypted with any password.
func tryPasswords(passwords []string, decrypt func(password string) ([]byte, error)) ([]byte, error) {
	if len(passwords) == 0 {
		return nil, fmt.Errorf("%w: the key is encrypted and no password was supplied", ErrIncorrectPassword)
	}

	for _, password := range passwords {
		der, err := decrypt(password)
		if err == nil {
			return der, nil
		}

		if !errors.Is(err, errWrongKey) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("%w: tried %d password(s)", ErrIncorrectPassword, len(passwords))
}

// isPlausibleKeyDER reports whether der has the outer shape of a private key
// in the given format. It is the wrong-password check for the stream ciphers,
// which have no padding, and backs up the padding check of the block ciphers.
//
// Every format is a DER SEQUENCE that spans the whole input and opens with an
// INTEGER version. A PKCS#8 PrivateKeyInfo must also follow it with an
// AlgorithmIdentifier and an OCTET STRING.
func isPlausibleKeyDER(der []byte, format PrivateKeyFormat) bool {
	input := cryptobyte.String(der)

	var seq cryptobyte.String

	if !input.ReadASN1(&seq, cbasn1.SEQUENCE) || !input.Empty() || !seq.SkipASN1(cbasn1.INTEGER) {
		return false
	}

	if format != PrivateKeyFormatPKCS8 {
		return true
	}

	return seq.SkipASN1(cbasn1.SEQUENCE) && seq.SkipASN1(cbasn1.OCTET_STRING)
}
