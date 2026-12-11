package cipherstring

// This file transcribes the cipher attribute tables of OpenSSL 3.0.22: the
// algorithm bits of ssl/ssl_local.h, the TLS 1.2 cipher suites of
// ssl/s3_lib.c (ssl3_ciphers) and the aliases of ssl/ssl_ciph.c
// (cipher_aliases). The names of the constants follow the OpenSSL macros
// (SSL_kRSA is kRSA, SSL_eNULL is eNULL, SSL_SHA1 is mSHA1, SSL_HIGH is high).

// Key exchange bits (Cipher.kx, SSL_k* in OpenSSL).
const (
	kRSA      uint32 = 0x00000001
	kDHE      uint32 = 0x00000002
	kECDHE    uint32 = 0x00000004
	kPSK      uint32 = 0x00000008
	kGOST     uint32 = 0x00000010
	kSRP      uint32 = 0x00000020
	kRSAPSK   uint32 = 0x00000040
	kECDHEPSK uint32 = 0x00000080
	kDHEPSK   uint32 = 0x00000100
	kGOST18   uint32 = 0x00000200

	// kAnyPSK is SSL_PSK: every key exchange that needs a pre-shared key.
	kAnyPSK = kPSK | kRSAPSK | kECDHEPSK | kDHEPSK
)

// Authentication bits (Cipher.auth, SSL_a* in OpenSSL).
const (
	aRSA    uint32 = 0x00000001
	aDSS    uint32 = 0x00000002
	aNULL   uint32 = 0x00000004
	aECDSA  uint32 = 0x00000008
	aPSK    uint32 = 0x00000010
	aGOST01 uint32 = 0x00000020
	aSRP    uint32 = 0x00000040
	aGOST12 uint32 = 0x00000080

	// aGOST is either GOST signature; the GOST 2012 suites with GOST 28147-89
	// accept both.
	aGOST = aGOST01 | aGOST12
)

// Symmetric cipher bits (Cipher.enc, SSL_e* and friends in OpenSSL).
const (
	eDES              uint32 = 0x00000001
	e3DES             uint32 = 0x00000002
	eRC4              uint32 = 0x00000004
	eRC2              uint32 = 0x00000008
	eIDEA             uint32 = 0x00000010
	eNULL             uint32 = 0x00000020
	eAES128           uint32 = 0x00000040
	eAES256           uint32 = 0x00000080
	eCAMELLIA128      uint32 = 0x00000100
	eCAMELLIA256      uint32 = 0x00000200
	eGOST89CNT        uint32 = 0x00000400
	eSEED             uint32 = 0x00000800
	eAES128GCM        uint32 = 0x00001000
	eAES256GCM        uint32 = 0x00002000
	eAES128CCM        uint32 = 0x00004000
	eAES256CCM        uint32 = 0x00008000
	eAES128CCM8       uint32 = 0x00010000
	eAES256CCM8       uint32 = 0x00020000
	eGOST89CNT12      uint32 = 0x00040000
	eCHACHA20POLY1305 uint32 = 0x00080000
	eARIA128GCM       uint32 = 0x00100000
	eARIA256GCM       uint32 = 0x00200000
	eMAGMA            uint32 = 0x00400000
	eKUZNYECHIK       uint32 = 0x00800000

	eAESGCM   = eAES128GCM | eAES256GCM
	eAESCCM8  = eAES128CCM8 | eAES256CCM8
	eAESCCM   = eAES128CCM | eAES256CCM | eAESCCM8
	eAES      = eAES128 | eAES256 | eAESGCM | eAESCCM
	eCAMELLIA = eCAMELLIA128 | eCAMELLIA256
	eARIA     = eARIA128GCM | eARIA256GCM
	eCBC      = eDES | e3DES | eRC2 | eIDEA | eAES128 | eAES256 | eCAMELLIA128 | eCAMELLIA256 | eSEED

	// eDisabled holds the ciphers OpenSSL 3.0 compiles in but cannot use
	// without the legacy provider: ssl_load_ciphers() fails to fetch them, so
	// the suites built on them never enter the list and an alias that names
	// only them is unknown. The default configuration does not load the
	// legacy provider.
	eDisabled = eDES | eRC4 | eRC2 | eIDEA | eSEED
)

// MAC bits (Cipher.mac, SSL_MD5 and friends in OpenSSL).
const (
	mMD5            uint32 = 0x00000001
	mSHA1           uint32 = 0x00000002
	mGOST94         uint32 = 0x00000004
	mGOST89MAC      uint32 = 0x00000008
	mSHA256         uint32 = 0x00000010
	mSHA384         uint32 = 0x00000020
	mAEAD           uint32 = 0x00000040
	mStreebog256    uint32 = 0x00000080
	mGOST89MAC12    uint32 = 0x00000100
	mStreebog512    uint32 = 0x00000200
	mMAGMAOMAC      uint32 = 0x00000400
	mKUZNYECHIKOMAC uint32 = 0x00000800
)

// Strength classes (Cipher.strength, algo_strength in OpenSSL). The first
// five bits form the strength mask, notDefault is the default mask; a rule
// matches on each mask separately.
const (
	strongNone uint32 = 0x00000001
	low        uint32 = 0x00000002
	medium     uint32 = 0x00000004
	high       uint32 = 0x00000008
	fips       uint32 = 0x00000010
	notDefault uint32 = 0x00000020

	strongMask  = strongNone | low | medium | high | fips
	defaultMask = notDefault
)

// Protocol versions (Cipher.minVersion, min_tls in OpenSSL).
const (
	ssl3  uint16 = 0x0300
	tls1  uint16 = 0x0301
	tls12 uint16 = 0x0303
)

// Cipher is a TLS 1.2 cipher suite as OpenSSL describes it.
type Cipher struct {
	// Name is the OpenSSL name of the suite.
	Name string
	// ID is the IANA cipher suite number.
	ID uint16

	kx, auth, enc, mac uint32
	minVersion         uint16
	strength           uint32
	bits               int
}

// ciphers lists the TLS 1.2 cipher suites of ssl/s3_lib.c in the order
// ssl3_get_cipher() returns them: ssl_sort_cipher_list() sorts the table by
// ID at start-up and ssl3_get_cipher() walks it backwards, so the IDs
// descend. That order breaks every tie in the sorting, so it is part of the
// table. The suites marked by eDisabled stay listed and are skipped when the
// list is built, as OpenSSL does.
var ciphers = [...]Cipher{
	{"GOST2012-NULL-GOST12", 0xFF87, kGOST, aGOST, eNULL, mStreebog256, tls1, strongNone, 0},
	{"LEGACY-GOST2012-GOST8912-GOST8912", 0xFF85, kGOST, aGOST, eGOST89CNT12, mGOST89MAC12, tls1, high, 256},
	{"RSA-PSK-CHACHA20-POLY1305", 0xCCAE, kRSAPSK, aRSA, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"DHE-PSK-CHACHA20-POLY1305", 0xCCAD, kDHEPSK, aPSK, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"ECDHE-PSK-CHACHA20-POLY1305", 0xCCAC, kECDHEPSK, aPSK, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"PSK-CHACHA20-POLY1305", 0xCCAB, kPSK, aPSK, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"DHE-RSA-CHACHA20-POLY1305", 0xCCAA, kDHE, aRSA, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA9, kECDHE, aECDSA, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"ECDHE-RSA-CHACHA20-POLY1305", 0xCCA8, kECDHE, aRSA, eCHACHA20POLY1305, mAEAD, tls12, high, 256},
	{"IANA-GOST2012-GOST8912-GOST8912", 0xC102, kGOST, aGOST, eGOST89CNT12, mGOST89MAC12, tls1, high, 256},
	{"GOST2012-MAGMA-MAGMAOMAC", 0xC101, kGOST18, aGOST12, eMAGMA, mMAGMAOMAC, tls12, high, 256},
	{"GOST2012-KUZNYECHIK-KUZNYECHIKOMAC", 0xC100, kGOST18, aGOST12, eKUZNYECHIK, mKUZNYECHIKOMAC, tls12, high, 256},
	{"ECDHE-ECDSA-AES256-CCM8", 0xC0AF, kECDHE, aECDSA, eAES256CCM8, mAEAD, tls12, high | notDefault, 256},
	{"ECDHE-ECDSA-AES128-CCM8", 0xC0AE, kECDHE, aECDSA, eAES128CCM8, mAEAD, tls12, high | notDefault, 128},
	{"ECDHE-ECDSA-AES256-CCM", 0xC0AD, kECDHE, aECDSA, eAES256CCM, mAEAD, tls12, high | notDefault, 256},
	{"ECDHE-ECDSA-AES128-CCM", 0xC0AC, kECDHE, aECDSA, eAES128CCM, mAEAD, tls12, high | notDefault, 128},
	{"DHE-PSK-AES256-CCM8", 0xC0AB, kDHEPSK, aPSK, eAES256CCM8, mAEAD, tls12, high | notDefault, 256},
	{"DHE-PSK-AES128-CCM8", 0xC0AA, kDHEPSK, aPSK, eAES128CCM8, mAEAD, tls12, high | notDefault, 128},
	{"PSK-AES256-CCM8", 0xC0A9, kPSK, aPSK, eAES256CCM8, mAEAD, tls12, high | notDefault, 256},
	{"PSK-AES128-CCM8", 0xC0A8, kPSK, aPSK, eAES128CCM8, mAEAD, tls12, high | notDefault, 128},
	{"DHE-PSK-AES256-CCM", 0xC0A7, kDHEPSK, aPSK, eAES256CCM, mAEAD, tls12, high | notDefault, 256},
	{"DHE-PSK-AES128-CCM", 0xC0A6, kDHEPSK, aPSK, eAES128CCM, mAEAD, tls12, high | notDefault, 128},
	{"PSK-AES256-CCM", 0xC0A5, kPSK, aPSK, eAES256CCM, mAEAD, tls12, high | notDefault, 256},
	{"PSK-AES128-CCM", 0xC0A4, kPSK, aPSK, eAES128CCM, mAEAD, tls12, high | notDefault, 128},
	{"DHE-RSA-AES256-CCM8", 0xC0A3, kDHE, aRSA, eAES256CCM8, mAEAD, tls12, high | notDefault, 256},
	{"DHE-RSA-AES128-CCM8", 0xC0A2, kDHE, aRSA, eAES128CCM8, mAEAD, tls12, high | notDefault, 128},
	{"AES256-CCM8", 0xC0A1, kRSA, aRSA, eAES256CCM8, mAEAD, tls12, high | notDefault, 256},
	{"AES128-CCM8", 0xC0A0, kRSA, aRSA, eAES128CCM8, mAEAD, tls12, high | notDefault, 128},
	{"DHE-RSA-AES256-CCM", 0xC09F, kDHE, aRSA, eAES256CCM, mAEAD, tls12, high | notDefault, 256},
	{"DHE-RSA-AES128-CCM", 0xC09E, kDHE, aRSA, eAES128CCM, mAEAD, tls12, high | notDefault, 128},
	{"AES256-CCM", 0xC09D, kRSA, aRSA, eAES256CCM, mAEAD, tls12, high | notDefault, 256},
	{"AES128-CCM", 0xC09C, kRSA, aRSA, eAES128CCM, mAEAD, tls12, high | notDefault, 128},
	{"ECDHE-PSK-CAMELLIA256-SHA384", 0xC09B, kECDHEPSK, aPSK, eCAMELLIA256, mSHA384, tls1, high | notDefault, 256},
	{"ECDHE-PSK-CAMELLIA128-SHA256", 0xC09A, kECDHEPSK, aPSK, eCAMELLIA128, mSHA256, tls1, high | notDefault, 128},
	{"RSA-PSK-CAMELLIA256-SHA384", 0xC099, kRSAPSK, aRSA, eCAMELLIA256, mSHA384, tls1, high | notDefault, 256},
	{"RSA-PSK-CAMELLIA128-SHA256", 0xC098, kRSAPSK, aRSA, eCAMELLIA128, mSHA256, tls1, high | notDefault, 128},
	{"DHE-PSK-CAMELLIA256-SHA384", 0xC097, kDHEPSK, aPSK, eCAMELLIA256, mSHA384, tls1, high | notDefault, 256},
	{"DHE-PSK-CAMELLIA128-SHA256", 0xC096, kDHEPSK, aPSK, eCAMELLIA128, mSHA256, tls1, high | notDefault, 128},
	{"PSK-CAMELLIA256-SHA384", 0xC095, kPSK, aPSK, eCAMELLIA256, mSHA384, tls1, high | notDefault, 256},
	{"PSK-CAMELLIA128-SHA256", 0xC094, kPSK, aPSK, eCAMELLIA128, mSHA256, tls1, high | notDefault, 128},
	{"ECDHE-RSA-CAMELLIA256-SHA384", 0xC077, kECDHE, aRSA, eCAMELLIA256, mSHA384, tls12, high | notDefault, 256},
	{"ECDHE-RSA-CAMELLIA128-SHA256", 0xC076, kECDHE, aRSA, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"ECDHE-ECDSA-CAMELLIA256-SHA384", 0xC073, kECDHE, aECDSA, eCAMELLIA256, mSHA384, tls12, high | notDefault, 256},
	{"ECDHE-ECDSA-CAMELLIA128-SHA256", 0xC072, kECDHE, aECDSA, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"RSA-PSK-ARIA256-GCM-SHA384", 0xC06F, kRSAPSK, aRSA, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"RSA-PSK-ARIA128-GCM-SHA256", 0xC06E, kRSAPSK, aRSA, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"DHE-PSK-ARIA256-GCM-SHA384", 0xC06D, kDHEPSK, aPSK, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"DHE-PSK-ARIA128-GCM-SHA256", 0xC06C, kDHEPSK, aPSK, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"PSK-ARIA256-GCM-SHA384", 0xC06B, kPSK, aPSK, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"PSK-ARIA128-GCM-SHA256", 0xC06A, kPSK, aPSK, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"ECDHE-ARIA256-GCM-SHA384", 0xC061, kECDHE, aRSA, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"ECDHE-ARIA128-GCM-SHA256", 0xC060, kECDHE, aRSA, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"ECDHE-ECDSA-ARIA256-GCM-SHA384", 0xC05D, kECDHE, aECDSA, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"ECDHE-ECDSA-ARIA128-GCM-SHA256", 0xC05C, kECDHE, aECDSA, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"DHE-DSS-ARIA256-GCM-SHA384", 0xC057, kDHE, aDSS, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"DHE-DSS-ARIA128-GCM-SHA256", 0xC056, kDHE, aDSS, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"DHE-RSA-ARIA256-GCM-SHA384", 0xC053, kDHE, aRSA, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"DHE-RSA-ARIA128-GCM-SHA256", 0xC052, kDHE, aRSA, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"ARIA256-GCM-SHA384", 0xC051, kRSA, aRSA, eARIA256GCM, mAEAD, tls12, high | notDefault, 256},
	{"ARIA128-GCM-SHA256", 0xC050, kRSA, aRSA, eARIA128GCM, mAEAD, tls12, high | notDefault, 128},
	{"ECDHE-PSK-NULL-SHA384", 0xC03B, kECDHEPSK, aPSK, eNULL, mSHA384, tls1, strongNone | fips, 0},
	{"ECDHE-PSK-NULL-SHA256", 0xC03A, kECDHEPSK, aPSK, eNULL, mSHA256, tls1, strongNone | fips, 0},
	{"ECDHE-PSK-NULL-SHA", 0xC039, kECDHEPSK, aPSK, eNULL, mSHA1, tls1, strongNone | fips, 0},
	{"ECDHE-PSK-AES256-CBC-SHA384", 0xC038, kECDHEPSK, aPSK, eAES256, mSHA384, tls1, high | fips, 256},
	{"ECDHE-PSK-AES128-CBC-SHA256", 0xC037, kECDHEPSK, aPSK, eAES128, mSHA256, tls1, high | fips, 128},
	{"ECDHE-PSK-AES256-CBC-SHA", 0xC036, kECDHEPSK, aPSK, eAES256, mSHA1, tls1, high | fips, 256},
	{"ECDHE-PSK-AES128-CBC-SHA", 0xC035, kECDHEPSK, aPSK, eAES128, mSHA1, tls1, high | fips, 128},
	{"ECDHE-RSA-AES256-GCM-SHA384", 0xC030, kECDHE, aRSA, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"ECDHE-RSA-AES128-GCM-SHA256", 0xC02F, kECDHE, aRSA, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"ECDHE-ECDSA-AES256-GCM-SHA384", 0xC02C, kECDHE, aECDSA, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02B, kECDHE, aECDSA, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"ECDHE-RSA-AES256-SHA384", 0xC028, kECDHE, aRSA, eAES256, mSHA384, tls12, high | fips, 256},
	{"ECDHE-RSA-AES128-SHA256", 0xC027, kECDHE, aRSA, eAES128, mSHA256, tls12, high | fips, 128},
	{"ECDHE-ECDSA-AES256-SHA384", 0xC024, kECDHE, aECDSA, eAES256, mSHA384, tls12, high | fips, 256},
	{"ECDHE-ECDSA-AES128-SHA256", 0xC023, kECDHE, aECDSA, eAES128, mSHA256, tls12, high | fips, 128},
	{"SRP-DSS-AES-256-CBC-SHA", 0xC022, kSRP, aDSS, eAES256, mSHA1, ssl3, high | notDefault, 256},
	{"SRP-RSA-AES-256-CBC-SHA", 0xC021, kSRP, aRSA, eAES256, mSHA1, ssl3, high, 256},
	{"SRP-AES-256-CBC-SHA", 0xC020, kSRP, aSRP, eAES256, mSHA1, ssl3, high, 256},
	{"SRP-DSS-AES-128-CBC-SHA", 0xC01F, kSRP, aDSS, eAES128, mSHA1, ssl3, high | notDefault, 128},
	{"SRP-RSA-AES-128-CBC-SHA", 0xC01E, kSRP, aRSA, eAES128, mSHA1, ssl3, high, 128},
	{"SRP-AES-128-CBC-SHA", 0xC01D, kSRP, aSRP, eAES128, mSHA1, ssl3, high, 128},
	{"AECDH-AES256-SHA", 0xC019, kECDHE, aNULL, eAES256, mSHA1, tls1, high | fips | notDefault, 256},
	{"AECDH-AES128-SHA", 0xC018, kECDHE, aNULL, eAES128, mSHA1, tls1, high | fips | notDefault, 128},
	{"AECDH-NULL-SHA", 0xC015, kECDHE, aNULL, eNULL, mSHA1, tls1, strongNone | fips, 0},
	{"ECDHE-RSA-AES256-SHA", 0xC014, kECDHE, aRSA, eAES256, mSHA1, tls1, high | fips, 256},
	{"ECDHE-RSA-AES128-SHA", 0xC013, kECDHE, aRSA, eAES128, mSHA1, tls1, high | fips, 128},
	{"ECDHE-RSA-NULL-SHA", 0xC010, kECDHE, aRSA, eNULL, mSHA1, tls1, strongNone | fips, 0},
	{"ECDHE-ECDSA-AES256-SHA", 0xC00A, kECDHE, aECDSA, eAES256, mSHA1, tls1, high | fips, 256},
	{"ECDHE-ECDSA-AES128-SHA", 0xC009, kECDHE, aECDSA, eAES128, mSHA1, tls1, high | fips, 128},
	{"ECDHE-ECDSA-NULL-SHA", 0xC006, kECDHE, aECDSA, eNULL, mSHA1, tls1, strongNone | fips, 0},
	{"ADH-CAMELLIA256-SHA256", 0x00C5, kDHE, aNULL, eCAMELLIA256, mSHA256, tls12, high | notDefault, 256},
	{"DHE-RSA-CAMELLIA256-SHA256", 0x00C4, kDHE, aRSA, eCAMELLIA256, mSHA256, tls12, high | notDefault, 256},
	{"DHE-DSS-CAMELLIA256-SHA256", 0x00C3, kDHE, aDSS, eCAMELLIA256, mSHA256, tls12, high | notDefault, 256},
	{"CAMELLIA256-SHA256", 0x00C0, kRSA, aRSA, eCAMELLIA256, mSHA256, tls12, high | notDefault, 256},
	{"ADH-CAMELLIA128-SHA256", 0x00BF, kDHE, aNULL, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"DHE-RSA-CAMELLIA128-SHA256", 0x00BE, kDHE, aRSA, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"DHE-DSS-CAMELLIA128-SHA256", 0x00BD, kDHE, aDSS, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"CAMELLIA128-SHA256", 0x00BA, kRSA, aRSA, eCAMELLIA128, mSHA256, tls12, high | notDefault, 128},
	{"RSA-PSK-NULL-SHA384", 0x00B9, kRSAPSK, aRSA, eNULL, mSHA384, tls1, strongNone | fips, 0},
	{"RSA-PSK-NULL-SHA256", 0x00B8, kRSAPSK, aRSA, eNULL, mSHA256, tls1, strongNone | fips, 0},
	{"RSA-PSK-AES256-CBC-SHA384", 0x00B7, kRSAPSK, aRSA, eAES256, mSHA384, tls1, high | fips, 256},
	{"RSA-PSK-AES128-CBC-SHA256", 0x00B6, kRSAPSK, aRSA, eAES128, mSHA256, tls1, high | fips, 128},
	{"DHE-PSK-NULL-SHA384", 0x00B5, kDHEPSK, aPSK, eNULL, mSHA384, tls1, strongNone | fips, 0},
	{"DHE-PSK-NULL-SHA256", 0x00B4, kDHEPSK, aPSK, eNULL, mSHA256, tls1, strongNone | fips, 0},
	{"DHE-PSK-AES256-CBC-SHA384", 0x00B3, kDHEPSK, aPSK, eAES256, mSHA384, tls1, high | fips, 256},
	{"DHE-PSK-AES128-CBC-SHA256", 0x00B2, kDHEPSK, aPSK, eAES128, mSHA256, tls1, high | fips, 128},
	{"PSK-NULL-SHA384", 0x00B1, kPSK, aPSK, eNULL, mSHA384, tls1, strongNone | fips, 0},
	{"PSK-NULL-SHA256", 0x00B0, kPSK, aPSK, eNULL, mSHA256, tls1, strongNone | fips, 0},
	{"PSK-AES256-CBC-SHA384", 0x00AF, kPSK, aPSK, eAES256, mSHA384, tls1, high | fips, 256},
	{"PSK-AES128-CBC-SHA256", 0x00AE, kPSK, aPSK, eAES128, mSHA256, tls1, high | fips, 128},
	{"RSA-PSK-AES256-GCM-SHA384", 0x00AD, kRSAPSK, aRSA, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"RSA-PSK-AES128-GCM-SHA256", 0x00AC, kRSAPSK, aRSA, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"DHE-PSK-AES256-GCM-SHA384", 0x00AB, kDHEPSK, aPSK, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"DHE-PSK-AES128-GCM-SHA256", 0x00AA, kDHEPSK, aPSK, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"PSK-AES256-GCM-SHA384", 0x00A9, kPSK, aPSK, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"PSK-AES128-GCM-SHA256", 0x00A8, kPSK, aPSK, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"ADH-AES256-GCM-SHA384", 0x00A7, kDHE, aNULL, eAES256GCM, mAEAD, tls12, high | fips | notDefault, 256},
	{"ADH-AES128-GCM-SHA256", 0x00A6, kDHE, aNULL, eAES128GCM, mAEAD, tls12, high | fips | notDefault, 128},
	{"DHE-DSS-AES256-GCM-SHA384", 0x00A3, kDHE, aDSS, eAES256GCM, mAEAD, tls12, high | fips | notDefault, 256},
	{"DHE-DSS-AES128-GCM-SHA256", 0x00A2, kDHE, aDSS, eAES128GCM, mAEAD, tls12, high | fips | notDefault, 128},
	{"DHE-RSA-AES256-GCM-SHA384", 0x009F, kDHE, aRSA, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"DHE-RSA-AES128-GCM-SHA256", 0x009E, kDHE, aRSA, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"AES256-GCM-SHA384", 0x009D, kRSA, aRSA, eAES256GCM, mAEAD, tls12, high | fips, 256},
	{"AES128-GCM-SHA256", 0x009C, kRSA, aRSA, eAES128GCM, mAEAD, tls12, high | fips, 128},
	{"ADH-SEED-SHA", 0x009B, kDHE, aNULL, eSEED, mSHA1, ssl3, medium | notDefault, 128},
	{"DHE-RSA-SEED-SHA", 0x009A, kDHE, aRSA, eSEED, mSHA1, ssl3, medium | notDefault, 128},
	{"DHE-DSS-SEED-SHA", 0x0099, kDHE, aDSS, eSEED, mSHA1, ssl3, medium | notDefault, 128},
	{"SEED-SHA", 0x0096, kRSA, aRSA, eSEED, mSHA1, ssl3, medium | notDefault, 128},
	{"RSA-PSK-AES256-CBC-SHA", 0x0095, kRSAPSK, aRSA, eAES256, mSHA1, ssl3, high | fips, 256},
	{"RSA-PSK-AES128-CBC-SHA", 0x0094, kRSAPSK, aRSA, eAES128, mSHA1, ssl3, high | fips, 128},
	{"DHE-PSK-AES256-CBC-SHA", 0x0091, kDHEPSK, aPSK, eAES256, mSHA1, ssl3, high | fips, 256},
	{"DHE-PSK-AES128-CBC-SHA", 0x0090, kDHEPSK, aPSK, eAES128, mSHA1, ssl3, high | fips, 128},
	{"PSK-AES256-CBC-SHA", 0x008D, kPSK, aPSK, eAES256, mSHA1, ssl3, high | fips, 256},
	{"PSK-AES128-CBC-SHA", 0x008C, kPSK, aPSK, eAES128, mSHA1, ssl3, high | fips, 128},
	{"ADH-CAMELLIA256-SHA", 0x0089, kDHE, aNULL, eCAMELLIA256, mSHA1, ssl3, high | notDefault, 256},
	{"DHE-RSA-CAMELLIA256-SHA", 0x0088, kDHE, aRSA, eCAMELLIA256, mSHA1, ssl3, high | notDefault, 256},
	{"DHE-DSS-CAMELLIA256-SHA", 0x0087, kDHE, aDSS, eCAMELLIA256, mSHA1, ssl3, high | notDefault, 256},
	{"CAMELLIA256-SHA", 0x0084, kRSA, aRSA, eCAMELLIA256, mSHA1, ssl3, high | notDefault, 256},
	{"GOST2001-NULL-GOST94", 0x0083, kGOST, aGOST01, eNULL, mGOST94, tls1, strongNone, 0},
	{"GOST2001-GOST89-GOST89", 0x0081, kGOST, aGOST01, eGOST89CNT, mGOST89MAC, tls1, high, 256},
	{"ADH-AES256-SHA256", 0x006D, kDHE, aNULL, eAES256, mSHA256, tls12, high | fips | notDefault, 256},
	{"ADH-AES128-SHA256", 0x006C, kDHE, aNULL, eAES128, mSHA256, tls12, high | fips | notDefault, 128},
	{"DHE-RSA-AES256-SHA256", 0x006B, kDHE, aRSA, eAES256, mSHA256, tls12, high | fips, 256},
	{"DHE-DSS-AES256-SHA256", 0x006A, kDHE, aDSS, eAES256, mSHA256, tls12, high | fips | notDefault, 256},
	{"DHE-RSA-AES128-SHA256", 0x0067, kDHE, aRSA, eAES128, mSHA256, tls12, high | fips, 128},
	{"ADH-CAMELLIA128-SHA", 0x0046, kDHE, aNULL, eCAMELLIA128, mSHA1, ssl3, high | notDefault, 128},
	{"DHE-RSA-CAMELLIA128-SHA", 0x0045, kDHE, aRSA, eCAMELLIA128, mSHA1, ssl3, high | notDefault, 128},
	{"DHE-DSS-CAMELLIA128-SHA", 0x0044, kDHE, aDSS, eCAMELLIA128, mSHA1, ssl3, high | notDefault, 128},
	{"CAMELLIA128-SHA", 0x0041, kRSA, aRSA, eCAMELLIA128, mSHA1, ssl3, high | notDefault, 128},
	{"DHE-DSS-AES128-SHA256", 0x0040, kDHE, aDSS, eAES128, mSHA256, tls12, high | fips | notDefault, 128},
	{"AES256-SHA256", 0x003D, kRSA, aRSA, eAES256, mSHA256, tls12, high | fips, 256},
	{"AES128-SHA256", 0x003C, kRSA, aRSA, eAES128, mSHA256, tls12, high | fips, 128},
	{"NULL-SHA256", 0x003B, kRSA, aRSA, eNULL, mSHA256, tls12, strongNone | fips, 0},
	{"ADH-AES256-SHA", 0x003A, kDHE, aNULL, eAES256, mSHA1, ssl3, high | fips | notDefault, 256},
	{"DHE-RSA-AES256-SHA", 0x0039, kDHE, aRSA, eAES256, mSHA1, ssl3, high | fips, 256},
	{"DHE-DSS-AES256-SHA", 0x0038, kDHE, aDSS, eAES256, mSHA1, ssl3, high | fips | notDefault, 256},
	{"AES256-SHA", 0x0035, kRSA, aRSA, eAES256, mSHA1, ssl3, high | fips, 256},
	{"ADH-AES128-SHA", 0x0034, kDHE, aNULL, eAES128, mSHA1, ssl3, high | fips | notDefault, 128},
	{"DHE-RSA-AES128-SHA", 0x0033, kDHE, aRSA, eAES128, mSHA1, ssl3, high | fips, 128},
	{"DHE-DSS-AES128-SHA", 0x0032, kDHE, aDSS, eAES128, mSHA1, ssl3, high | fips | notDefault, 128},
	{"AES128-SHA", 0x002F, kRSA, aRSA, eAES128, mSHA1, ssl3, high | fips, 128},
	{"RSA-PSK-NULL-SHA", 0x002E, kRSAPSK, aRSA, eNULL, mSHA1, ssl3, strongNone | fips, 0},
	{"DHE-PSK-NULL-SHA", 0x002D, kDHEPSK, aPSK, eNULL, mSHA1, ssl3, strongNone | fips, 0},
	{"PSK-NULL-SHA", 0x002C, kPSK, aPSK, eNULL, mSHA1, ssl3, strongNone | fips, 0},
	{"IDEA-CBC-SHA", 0x0007, kRSA, aRSA, eIDEA, mSHA1, ssl3, medium | notDefault, 128},
	{"NULL-SHA", 0x0002, kRSA, aRSA, eNULL, mSHA1, ssl3, strongNone | fips, 0},
	{"NULL-MD5", 0x0001, kRSA, aRSA, eNULL, mMD5, ssl3, strongNone, 0},
}

// alias is a cipher_aliases entry: a name that selects every suite matching
// its bits.
type alias struct {
	name               string
	kx, auth, enc, mac uint32
	minVersion         uint16
	strength           uint32
}

// aliases lists cipher_aliases of ssl/ssl_ciph.c in source order. Every
// field set in an entry must match a suite for the alias to select it.
var aliases = [...]alias{
	// ALL does not include eNULL, which must be enabled explicitly.
	{"ALL", 0, 0, ^eNULL, 0, 0, 0},
	{"COMPLEMENTOFALL", 0, 0, eNULL, 0, 0, 0},
	// COMPLEMENTOFDEFAULT does not include the suites missing from ALL.
	{"COMPLEMENTOFDEFAULT", 0, 0, 0, 0, 0, notDefault},

	// Key exchange.
	{"kRSA", kRSA, 0, 0, 0, 0, 0},
	{"kEDH", kDHE, 0, 0, 0, 0, 0},
	{"kDHE", kDHE, 0, 0, 0, 0, 0},
	{"DH", kDHE, 0, 0, 0, 0, 0},
	{"kEECDH", kECDHE, 0, 0, 0, 0, 0},
	{"kECDHE", kECDHE, 0, 0, 0, 0, 0},
	{"ECDH", kECDHE, 0, 0, 0, 0, 0},
	{"kPSK", kPSK, 0, 0, 0, 0, 0},
	{"kRSAPSK", kRSAPSK, 0, 0, 0, 0, 0},
	{"kECDHEPSK", kECDHEPSK, 0, 0, 0, 0, 0},
	{"kDHEPSK", kDHEPSK, 0, 0, 0, 0, 0},
	{"kSRP", kSRP, 0, 0, 0, 0, 0},
	{"kGOST", kGOST, 0, 0, 0, 0, 0},
	{"kGOST18", kGOST18, 0, 0, 0, 0, 0},

	// Server authentication.
	{"aRSA", 0, aRSA, 0, 0, 0, 0},
	{"aDSS", 0, aDSS, 0, 0, 0, 0},
	{"DSS", 0, aDSS, 0, 0, 0, 0},
	{"aNULL", 0, aNULL, 0, 0, 0, 0},
	{"aECDSA", 0, aECDSA, 0, 0, 0, 0},
	{"ECDSA", 0, aECDSA, 0, 0, 0, 0},
	{"aPSK", 0, aPSK, 0, 0, 0, 0},
	{"aGOST01", 0, aGOST01, 0, 0, 0, 0},
	{"aGOST12", 0, aGOST12, 0, 0, 0, 0},
	{"aGOST", 0, aGOST, 0, 0, 0, 0},
	{"aSRP", 0, aSRP, 0, 0, 0, 0},

	// Key exchange combined with authentication.
	{"EDH", kDHE, ^aNULL, 0, 0, 0, 0},
	{"DHE", kDHE, ^aNULL, 0, 0, 0, 0},
	{"EECDH", kECDHE, ^aNULL, 0, 0, 0, 0},
	{"ECDHE", kECDHE, ^aNULL, 0, 0, 0, 0},
	{"NULL", 0, 0, eNULL, 0, 0, 0},
	{"RSA", kRSA, aRSA, 0, 0, 0, 0},
	{"ADH", kDHE, aNULL, 0, 0, 0, 0},
	{"AECDH", kECDHE, aNULL, 0, 0, 0, 0},
	{"PSK", kAnyPSK, 0, 0, 0, 0, 0},
	{"SRP", kSRP, 0, 0, 0, 0, 0},

	// Symmetric encryption.
	{"3DES", 0, 0, e3DES, 0, 0, 0},
	{"RC4", 0, 0, eRC4, 0, 0, 0},
	{"RC2", 0, 0, eRC2, 0, 0, 0},
	{"IDEA", 0, 0, eIDEA, 0, 0, 0},
	{"SEED", 0, 0, eSEED, 0, 0, 0},
	{"eNULL", 0, 0, eNULL, 0, 0, 0},
	{"GOST89", 0, 0, eGOST89CNT | eGOST89CNT12 | eMAGMA | eKUZNYECHIK, 0, 0, 0},
	{"AES128", 0, 0, eAES128 | eAES128GCM | eAES128CCM | eAES128CCM8, 0, 0, 0},
	{"AES256", 0, 0, eAES256 | eAES256GCM | eAES256CCM | eAES256CCM8, 0, 0, 0},
	{"AES", 0, 0, eAES, 0, 0, 0},
	{"AESGCM", 0, 0, eAESGCM, 0, 0, 0},
	{"AESCCM", 0, 0, eAESCCM, 0, 0, 0},
	{"AESCCM8", 0, 0, eAESCCM8, 0, 0, 0},
	{"CAMELLIA128", 0, 0, eCAMELLIA128, 0, 0, 0},
	{"CAMELLIA256", 0, 0, eCAMELLIA256, 0, 0, 0},
	{"CAMELLIA", 0, 0, eCAMELLIA, 0, 0, 0},
	{"CHACHA20", 0, 0, eCHACHA20POLY1305, 0, 0, 0},
	// In OpenSSL 3.0 this name is an alias for both GOST 2012 suites with
	// GOST 28147-89 (0xFF85 and 0xC102); OpenSSL 1.1.1 used it as the name of
	// 0xFF85 alone.
	{"GOST2012-GOST8912-GOST8912", 0, 0, eGOST89CNT12, 0, 0, 0},
	{"ARIA", 0, 0, eARIA, 0, 0, 0},
	{"ARIAGCM", 0, 0, eARIA, 0, 0, 0},
	{"ARIA128", 0, 0, eARIA128GCM, 0, 0, 0},
	{"ARIA256", 0, 0, eARIA256GCM, 0, 0, 0},
	{"CBC", 0, 0, eCBC, 0, 0, 0},

	// MAC.
	{"MD5", 0, 0, 0, mMD5, 0, 0},
	{"SHA1", 0, 0, 0, mSHA1, 0, 0},
	{"SHA", 0, 0, 0, mSHA1, 0, 0},
	{"GOST94", 0, 0, 0, mGOST94, 0, 0},
	{"GOST89MAC", 0, 0, 0, mGOST89MAC | mGOST89MAC12, 0, 0},
	{"SHA256", 0, 0, 0, mSHA256, 0, 0},
	{"SHA384", 0, 0, 0, mSHA384, 0, 0},
	{"GOST12", 0, 0, 0, mStreebog256, 0, 0},

	// Protocol version: the version that introduced the suite, matched
	// exactly.
	{"SSLv3", 0, 0, 0, 0, ssl3, 0},
	{"TLSv1", 0, 0, 0, 0, tls1, 0},
	{"TLSv1.0", 0, 0, 0, 0, tls1, 0},
	{"TLSv1.2", 0, 0, 0, 0, tls12, 0},

	// Strength classes.
	{"LOW", 0, 0, 0, 0, 0, low},
	{"MEDIUM", 0, 0, 0, 0, 0, medium},
	{"HIGH", 0, 0, 0, 0, 0, high},
	// FIPS 140-2 approved suites.
	{"FIPS", 0, 0, ^eNULL, 0, 0, fips},

	// The historical "EDH-" names of two "DHE-" suites.
	{"EDH-DSS-DES-CBC3-SHA", kDHE, aDSS, e3DES, mSHA1, 0, high | fips},
	{"EDH-RSA-DES-CBC3-SHA", kDHE, aRSA, e3DES, mSHA1, 0, high | fips},
}
