package gostls

import (
	"fmt"

	"github.com/tarantool/go-gostls/internal/cipherstring"
	"github.com/tarantool/go-gostls/internal/suites"
)

// CipherSuitesFromOpenSSL evaluates an OpenSSL cipher string, such as
// "HIGH:!aNULL:!MD5" or "ECDHE+AESGCM:GOST2012-KUZNYECHIK-KUZNYECHIKOMAC", and
// returns the IDs of the cipher suites it selects in OpenSSL's order, for use
// as [Config.CipherSuites]. It is meant for moving a configuration written
// for OpenSSL, such as Tarantool's ssl_ciphers, to this package.
//
// The evaluation follows OpenSSL 3.0.22 with gost-engine loaded: its suite
// attributes, its aliases (ALL, DEFAULT, COMPLEMENTOFDEFAULT, HIGH, kECDHE,
// aGOST12, AESGCM, ...), and its operators ':' (or ',', ';', space), '!',
// '-', '+', "A+B" and @STRENGTH. The result is what an OpenSSL 3.0 TLS 1.2
// client would offer, as `openssl ciphers -s -tls1_2` prints it, restricted
// to the suites this package implements. Other OpenSSL versions may answer
// differently: DEFAULT and the HIGH and MEDIUM classes change between
// releases, and OpenSSL 1.1.1 names suite 0xFF85 GOST2012-GOST8912-GOST8912,
// where 3.0 names it LEGACY-GOST2012-GOST8912-GOST8912 and uses the old name
// as an alias for both 0xFF85 and 0xC102.
//
// "@SECLEVEL=n" filters the suites as OpenSSL does: level 3 and above keep
// only forward-secret suites, which drops RSA key exchange and every GOST
// suite, and level 4 and above also drop AES-128 and SHA-1. Without the
// command the level is 2, the default of the Debian and Ubuntu OpenSSL
// packages; levels 0 to 2 keep every suite this package implements. The
// other effects of a security level, such as minimum key sizes, are not
// reproduced.
//
// Names OpenSSL does not know are ignored, as OpenSSL ignores them. TLS 1.3
// suites are not part of an OpenSSL cipher string (OpenSSL takes them from a
// separate setting) and this package speaks TLS 1.2 only, so their names
// are unknown here too.
//
// unsupported lists, by OpenSSL name and in OpenSSL's order, the suites an
// OpenSSL client would offer that this package does not implement, so the
// caller can tell what the migration loses. PSK and SRP suites are not
// listed: an OpenSSL client offers them only when PSK or SRP is configured.
//
// A malformed string is an error, as is one that selects no suite this
// package implements; unsupported is still returned in the latter case.
func CipherSuitesFromOpenSSL(s string) (ids []uint16, unsupported []string, err error) {
	list, err := cipherstring.Evaluate(s)
	if err != nil {
		return nil, nil, fmt.Errorf("gostls: OpenSSL cipher string %q: %w", s, err)
	}

	for _, c := range list.Offered() {
		if _, ok := suites.Lookup(c.ID); ok {
			ids = append(ids, c.ID)
		} else {
			unsupported = append(unsupported, c.Name)
		}
	}

	if len(ids) == 0 {
		return nil, unsupported, fmt.Errorf("gostls: OpenSSL cipher string %q selects no implemented suite: %w",
			s, cipherstring.ErrNoCipherMatch)
	}

	return ids, unsupported, nil
}
