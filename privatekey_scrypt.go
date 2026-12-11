package gostls

import (
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/scrypt"
)

// Caps on the scrypt parameters of an encrypted key.
//
// Like the PBKDF2 iteration count, N, r and p come from the key file, and
// scrypt is designed to be expensive: it allocates two buffers, 128·r·N and
// 128·r·p bytes, and its time grows with N·r·p. All three are bounded before
// anything is allocated.
//
// OpenSSL 3 writes N = 2^14, r = 8, p = 1 by default (`openssl pkcs8 -topk8
// -scrypt`): 16 MiB and about 60 ms here. It cannot itself write or read a key
// that needs more than 32 MiB (N = 2^15 with r = 8 already fails with "memory
// limit exceeded"), so a key OpenSSL can use is far below these caps. They
// leave room for keys from other tools with stronger settings, such as
// N = 2^18, r = 8 (256 MiB, about a second), measured with
// golang.org/x/crypto/scrypt at about 0.46 µs per unit of N·r·p.
const (
	// maxScryptMemory caps each of the two buffers, 128·r·N and 128·r·p
	// bytes: 8 times what OpenSSL 3 allows itself. Under maxScryptWork only
	// one of them can be large, so together they stay close to the cap.
	maxScryptMemory = 256 << 20
	// maxScryptWork caps N·r·p, about 4 seconds per password: the default
	// N and r with p = 64, or N = 2^18, r = 8 with p = 4.
	maxScryptWork = 1 << 23
	// scryptBlockBytes is the size of one scrypt block per unit of r.
	scryptBlockBytes = 128
)

// parseScrypt parses scrypt-params (RFC 7914 section 7.1) and returns the key
// derivation for a key of keySize bytes:
//
//	scrypt-params ::= SEQUENCE {
//	    salt OCTET STRING,
//	    costParameter INTEGER (1..MAX),
//	    blockSize INTEGER (1..MAX),
//	    parallelizationParameter INTEGER (1..MAX),
//	    keyLength INTEGER (1..MAX) OPTIONAL }
func parseScrypt(params cryptobyte.String, keySize int) (func(password string) ([]byte, error), error) {
	var (
		seq, salt                    cryptobyte.String
		cost, blockSize, parallelism int64
	)

	if !params.ReadASN1(&seq, cbasn1.SEQUENCE) || !params.Empty() ||
		!seq.ReadASN1(&salt, cbasn1.OCTET_STRING) ||
		!seq.ReadASN1Integer(&cost) || !seq.ReadASN1Integer(&blockSize) || !seq.ReadASN1Integer(&parallelism) {
		return nil, fmt.Errorf("%w: invalid scrypt-params", errMalformedEncryptedKey)
	}

	if seq.PeekASN1Tag(cbasn1.INTEGER) {
		var keyLength int64

		if !seq.ReadASN1Integer(&keyLength) || keyLength != int64(keySize) {
			return nil, fmt.Errorf("%w: scrypt key length does not match the cipher", errMalformedEncryptedKey)
		}
	}

	if !seq.Empty() {
		return nil, fmt.Errorf("%w: trailing data in scrypt-params", errMalformedEncryptedKey)
	}

	err := checkScryptParams(cost, blockSize, parallelism)
	if err != nil {
		return nil, err
	}

	return func(password string) ([]byte, error) {
		key, err := scrypt.Key([]byte(password), salt, int(cost), int(blockSize), int(parallelism), keySize)
		if err != nil {
			return nil, fmt.Errorf("tls: private key: scrypt: %w", err)
		}

		return key, nil
	}, nil
}

// checkScryptParams checks that the scrypt parameters are valid (RFC 7914
// section 2: N a power of two above 1, r and p positive) and within the caps.
// The checks divide rather than multiply, so no product can overflow.
func checkScryptParams(cost, blockSize, parallelism int64) error {
	if cost < 2 || cost&(cost-1) != 0 || blockSize < 1 || parallelism < 1 {
		return fmt.Errorf("%w: invalid scrypt parameters N=%d r=%d p=%d",
			errMalformedEncryptedKey, cost, blockSize, parallelism)
	}

	if blockSize > maxScryptWork/cost || parallelism > maxScryptWork/(cost*blockSize) {
		return fmt.Errorf("%w: scrypt parameters N=%d r=%d p=%d exceed the work limit N·r·p <= %d",
			errUnsupportedKeyEncryption, cost, blockSize, parallelism, maxScryptWork)
	}

	// N·r·p <= 2^23 bounds every product of two factors.
	if blockSize*cost > maxScryptMemory/scryptBlockBytes || blockSize*parallelism > maxScryptMemory/scryptBlockBytes {
		return fmt.Errorf("%w: scrypt parameters N=%d r=%d p=%d need a buffer above %d bytes",
			errUnsupportedKeyEncryption, cost, blockSize, parallelism, maxScryptMemory)
	}

	return nil
}
