package gostls_test

import (
	"bufio"
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// offeredGolden is one record of the `openssl ciphers -s -tls1_2` golden file:
// a cipher string and the suites OpenSSL 3.0.22 with gost-engine offers for
// it, or the error it reported.
type offeredGolden struct {
	rule  string
	ids   []uint16
	names []string
	err   bool
}

// readOfferedGolden parses the golden file of the cipherstring package; see
// internal/cipherstring/testdata/generate.sh for how it was produced.
func readOfferedGolden(t *testing.T) []offeredGolden {
	t.Helper()

	f, err := os.Open(filepath.Join("internal", "cipherstring", "testdata", "engine-offer.txt.gz"))
	testutil.NoErr(t, err, "open golden file")

	defer func() { _ = f.Close() }()

	zr, err := gzip.NewReader(f)
	testutil.NoErr(t, err, "decompress golden file")

	defer func() { _ = zr.Close() }()

	var records []offeredGolden

	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()

		switch {
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "=== "):
			records = append(records, offeredGolden{rule: strings.TrimPrefix(line, "=== ")})
		case strings.HasPrefix(line, "error: "):
			records[len(records)-1].err = true
		default:
			// "0xC0,0x2C ECDHE-ECDSA-AES256-GCM-SHA384".
			id, err := strconv.ParseUint(strings.NewReplacer("0x", "", ",", "").Replace(line[:9]), 16, 16)
			testutil.NoErr(t, err, "parse suite ID in "+line)

			rec := &records[len(records)-1]

			rec.ids = append(rec.ids, uint16(id))
			rec.names = append(rec.names, line[10:])
		}
	}

	testutil.NoErr(t, sc.Err(), "read golden file")
	testutil.MinLen(t, records, 1, "golden records")

	return records
}

// registeredIDs returns the IDs of every suite this package implements.
func registeredIDs() map[uint16]bool {
	ids := make(map[uint16]bool)
	for _, s := range gostls.AllSuites() {
		ids[s.ID] = true
	}

	return ids
}

func TestCipherSuitesFromOpenSSL_MatchesOpenSSL(t *testing.T) {
	t.Parallel()

	registered := registeredIDs()

	for _, rec := range readOfferedGolden(t) {
		// Arrange: OpenSSL's answer split into the suites this package
		// implements and the ones it does not.
		var (
			wantIDs         []uint16
			wantUnsupported []string
		)

		for i, id := range rec.ids {
			if registered[id] {
				wantIDs = append(wantIDs, id)
			} else {
				wantUnsupported = append(wantUnsupported, rec.names[i])
			}
		}

		// Act.
		ids, unsupported, err := gostls.CipherSuitesFromOpenSSL(rec.rule)

		// Assert.
		if len(wantIDs) == 0 {
			if err == nil {
				t.Errorf("CipherSuitesFromOpenSSL(%q) = %#04x, want an error", rec.rule, ids)
			}
		} else if err != nil {
			t.Errorf("CipherSuitesFromOpenSSL(%q): unexpected error %v", rec.rule, err)
		}

		if !slices.Equal(ids, wantIDs) {
			t.Errorf("CipherSuitesFromOpenSSL(%q) IDs:\n got %#04x\nwant %#04x", rec.rule, ids, wantIDs)
		}

		if !rec.err && !slices.Equal(unsupported, wantUnsupported) {
			t.Errorf("CipherSuitesFromOpenSSL(%q) unsupported:\n got %v\nwant %v",
				rec.rule, unsupported, wantUnsupported)
		}
	}
}

func TestCipherSuitesFromOpenSSL_AllReachesEverySuite(t *testing.T) {
	t.Parallel()

	// Act.
	ids, _, err := gostls.CipherSuitesFromOpenSSL("ALL")

	// Assert.
	testutil.NoErr(t, err, "CipherSuitesFromOpenSSL")

	for id := range registeredIDs() {
		if !slices.Contains(ids, id) {
			t.Errorf("registered suite %#04x is not selected by ALL", id)
		}
	}
}

func TestCipherSuitesFromOpenSSL_Errors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name            string
		rule            string
		wantErr         string
		wantUnsupported []string
	}{
		{
			name:    "malformed",
			rule:    "HIGH:+",
			wantErr: "invalid command",
		},
		{
			name:    "no match",
			rule:    "NO-SUCH-SUITE",
			wantErr: "no cipher match",
		},
		{
			name:            "only unsupported suites",
			rule:            "DHE-DSS-AES256-GCM-SHA384:AES128-CCM",
			wantErr:         "selects no implemented suite",
			wantUnsupported: []string{"DHE-DSS-AES256-GCM-SHA384", "AES128-CCM"},
		},
		{
			name:    "TLS 1.3 suite",
			rule:    "TLS_AES_128_GCM_SHA256",
			wantErr: "no cipher match",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			ids, unsupported, err := gostls.CipherSuitesFromOpenSSL(tc.rule)

			// Assert.
			testutil.ErrContains(t, err, tc.wantErr, "CipherSuitesFromOpenSSL")
			testutil.Len(t, ids, 0, "IDs")

			if !slices.Equal(unsupported, tc.wantUnsupported) {
				t.Errorf("unsupported = %v, want %v", unsupported, tc.wantUnsupported)
			}
		})
	}
}
