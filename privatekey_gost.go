package gostls

import (
	"crypto/cipher"
	"encoding/asn1"
	"fmt"

	gost "github.com/tarantool/go-gostcrypto"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// The GOST ciphers gost-engine (v3) can put in a PBES2 key, with the
// parameters it writes for them. Ciphers without an OID there (Kuznyechik and
// Magma in CBC mode, `-kuznyechik-cbc`, `-magma-cbc`) cannot be used for key
// encryption at all, and the AEAD and OMAC modes are refused by OpenSSL or the
// engine.
const (
	// oidGOST28147 is id-Gost28147-89 (RFC 4357 section 10.3): GOST 28147-89
	// in CFB mode with CryptoPro key meshing, `-gost89`. Its parameters are
	// Gost28147-89-Parameters ::= SEQUENCE { iv OCTET STRING (SIZE (8)),
	// encryptionParamSet OBJECT IDENTIFIER }.
	oidGOST28147 = "1.2.643.2.2.21"
	// oidKuznyechikCTRACPKM is id-tc26-cipher-gostr3412-2015-kuznyechik-ctracpkm
	// (R 1323565.1.017-2018), `-kuznyechik-ctr-acpkm`. Its parameters are
	// SEQUENCE { ukm OCTET STRING (SIZE (16)) }: the first 8 bytes are the IV,
	// the rest is a KDF seed only the OMAC variant uses.
	oidKuznyechikCTRACPKM = "1.2.643.7.1.1.5.2.1"
	// oidMagmaCTRACPKM is id-tc26-cipher-gostr3412-2015-magma-ctracpkm,
	// `-magma-ctr-acpkm`. Its parameters are SEQUENCE { ukm OCTET STRING
	// (SIZE (12)) }: a 4-byte IV and an 8-byte KDF seed.
	oidMagmaCTRACPKM = "1.2.643.7.1.1.5.1.1"

	// The GOST 28147-89 parameter sets go-gostcrypto has S-boxes for. TC26 Z
	// is what gost-engine writes unless CRYPT_PARAMS says otherwise.
	oidGOST28147ParamSetZ          = "1.2.643.7.1.2.5.1.1" // RFC 7836 appendix A.1.
	oidGOST28147ParamSetCryptoProA = "1.2.643.2.2.31.1"    // RFC 4357 section 11.2.
)

// Sizes of the GOST key encryption parameters, in bytes.
const (
	gost28147KeySize   = 32
	gost28147IVSize    = 8
	kuznyechikUKMSize  = 16
	magmaUKMSize       = 12
	gostACPKMKeySize   = 32
	cryptoProMeshEvery = 1024
)

// ACPKM section sizes, in bytes, as gost-engine sets them when it initialises
// the cipher with the key (gost_grasshopper_cipher.c, c->section_size = 4096;
// gost_crypt.c, c->key_meshing = 1024). The larger CMS sections its ASN.1
// parameter hooks set are overwritten by that initialisation.
const (
	kuznyechikACPKMSection = 4096
	magmaACPKMSection      = 1024
)

// cryptoProKeyMeshingKey is the constant C of the CryptoPro key meshing
// (RFC 4357 section 2.3.2).
const cryptoProKeyMeshingKey = "\x69\x00\x72\x22\x64\xC9\x04\x23\x8D\x3A\xDB\x96\x46\xE9\x2A\xC4" +
	"\x18\xFE\xAC\x94\x00\xED\x07\x12\xC0\x86\xDC\xC2\xEF\x4C\xA9\x2B"

// newGOST28147KeyCipher parses Gost28147-89-Parameters and returns the
// GOST 28147-89 CFB cipher they describe.
func newGOST28147KeyCipher(params cryptobyte.String) (keyCipher, error) {
	var (
		seq, iv  cryptobyte.String
		paramSet asn1.ObjectIdentifier
	)

	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() ||
		!seq.ReadASN1(&iv, cbasn1.OCTET_STRING) || len(iv) != gost28147IVSize ||
		!seq.ReadASN1ObjectIdentifier(&paramSet) || !seq.Empty() {
		return keyCipher{}, fmt.Errorf("%w: invalid GOST 28147-89 parameters", errMalformedEncryptedKey)
	}

	var sbox *gost.Sbox

	switch paramSet.String() {
	case oidGOST28147ParamSetZ:
		sbox = gost.SboxTC26Z
	case oidGOST28147ParamSetCryptoProA:
		sbox = gost.SboxCryptoProA
	default:
		return keyCipher{}, fmt.Errorf("%w: GOST 28147-89 parameter set %s", errUnsupportedKeyEncryption, paramSet)
	}

	decrypt := func(key, ciphertext []byte) ([]byte, error) {
		return gost28147CFBDecrypt(key, iv, sbox, ciphertext), nil
	}

	return keyCipher{keySize: gost28147KeySize, decrypt: decrypt}, nil
}

// gost28147CFBDecrypt decrypts in GOST 28147-89 CFB mode with CryptoPro key
// meshing every 1024 bytes (RFC 4357 section 2.3.2), as gost-engine's
// gost_cipher_do_cfb does for a parameter set with key meshing on — which all
// of them are.
func gost28147CFBDecrypt(key, iv []byte, sbox *gost.Sbox, ciphertext []byte) []byte {
	block := gost.NewGOST28147Cipher(key, sbox)
	plaintext := make([]byte, len(ciphertext))

	var register, gamma [gost28147IVSize]byte

	copy(register[:], iv)

	for off := 0; off < len(ciphertext); off += gost28147IVSize {
		if off > 0 && off%cryptoProMeshEvery == 0 {
			var newKey [gost28147KeySize]byte

			for i := 0; i < gost28147KeySize; i += gost28147IVSize {
				block.Decrypt(newKey[i:i+gost28147IVSize], []byte(cryptoProKeyMeshingKey[i:i+gost28147IVSize]))
			}

			block = gost.NewGOST28147Cipher(newKey[:], sbox)
			block.Encrypt(register[:], register[:])
		}

		block.Encrypt(gamma[:], register[:])

		end := min(off+gost28147IVSize, len(ciphertext))
		copy(register[:], ciphertext[off:end])

		for i := off; i < end; i++ {
			plaintext[i] = ciphertext[i] ^ gamma[i-off]
		}
	}

	return plaintext
}

// newCTRACPKMKeyCipher parses the SEQUENCE { ukm OCTET STRING } parameters of
// Kuznyechik or Magma in CTR-ACPKM mode and returns the cipher. The counter
// block starts as the IV half of the UKM followed by zeros (GOST R 34.13-2015
// section 4.2), and ACPKM (RFC 8645) rekeys after every section.
func newCTRACPKMKeyCipher(
	params cryptobyte.String,
	ukmSize, blockSize, section int,
	newBlock func(key []byte) cipher.Block,
) (keyCipher, error) {
	var seq, ukm cryptobyte.String

	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() ||
		!seq.ReadASN1(&ukm, cbasn1.OCTET_STRING) || len(ukm) != ukmSize || !seq.Empty() {
		return keyCipher{}, fmt.Errorf("%w: invalid CTR-ACPKM parameters", errMalformedEncryptedKey)
	}

	// The IV is half a block: 8 bytes for Kuznyechik, 4 for Magma.
	iv := make([]byte, blockSize)
	copy(iv, ukm[:blockSize/2])

	decrypt := func(key, ciphertext []byte) ([]byte, error) {
		ctr, err := gost.NewCTRACPKM(newBlock, key, iv, section)
		if err != nil {
			return nil, fmt.Errorf("tls: private key: %w", err)
		}

		plaintext := make([]byte, len(ciphertext))
		ctr.XORKeyStream(plaintext, ciphertext)

		return plaintext, nil
	}

	return keyCipher{keySize: gostACPKMKeySize, decrypt: decrypt}, nil
}
