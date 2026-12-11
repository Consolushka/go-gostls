//nolint:testpackage // white-box: compares the unexported suite attributes and tables.
package cipherstring

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The gzip-compressed golden files hold what `openssl ciphers -V` of OpenSSL
// 3.0.22 printed for every string of testdata/cipher_strings.txt;
// testdata/generate.sh explains how they were made.

// goldenRecord is one cipher string and OpenSSL's answer to it.
type goldenRecord struct {
	rule string
	// names holds the TLS 1.2 suites in OpenSSL's order; TLS 1.3 suites,
	// which come from SSL_CTX_set_ciphersuites, are left out.
	names []string
	// err is the reason OpenSSL gave for rejecting the string, if it did.
	err string
}

// readGolden parses one gzip-compressed golden file.
func readGolden(t *testing.T, name string) []goldenRecord {
	t.Helper()

	f, err := os.DirFS("testdata").Open(name)
	if err != nil {
		t.Fatalf("open golden file: %v", err)
	}

	defer func() { _ = f.Close() }()

	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("decompress golden file: %v", err)
	}

	defer func() { _ = zr.Close() }()

	var records []goldenRecord

	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()

		switch {
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "=== "):
			records = append(records, goldenRecord{rule: strings.TrimPrefix(line, "=== ")})
		case len(records) == 0:
			t.Fatalf("%s: line %q before the first record", name, line)
		case strings.HasPrefix(line, "error: "):
			records[len(records)-1].err = strings.TrimPrefix(line, "error: ")
		default:
			id, suiteName, ok := parseSuiteLine(line)
			if !ok {
				t.Fatalf("%s: malformed line %q", name, line)
			}

			if id>>8 != 0x13 {
				records[len(records)-1].names = append(records[len(records)-1].names, suiteName)
			}
		}
	}

	err = sc.Err()
	if err != nil {
		t.Fatalf("read golden file: %v", err)
	}

	if len(records) == 0 {
		t.Fatalf("%s: no records", name)
	}

	return records
}

// parseSuiteLine parses "0xC0,0x2C ECDHE-ECDSA-AES256-GCM-SHA384".
func parseSuiteLine(line string) (uint16, string, bool) {
	idText, name, ok := strings.Cut(line, " ")
	if !ok {
		return 0, "", false
	}

	hi, lo, ok := strings.Cut(idText, ",")
	if !ok {
		return 0, "", false
	}

	h, errHi := strconv.ParseUint(strings.TrimPrefix(hi, "0x"), 16, 8)
	l, errLo := strconv.ParseUint(strings.TrimPrefix(lo, "0x"), 16, 8)

	if errHi != nil || errLo != nil {
		return 0, "", false
	}

	return uint16(h<<8 | l), name, true
}

// goldenError maps an OpenSSL error reason to the error Evaluate returns.
func goldenError(t *testing.T, reason string) error {
	t.Helper()

	switch reason {
	case "invalid command":
		return ErrInvalidCommand
	case "no cipher match":
		return ErrNoCipherMatch
	default:
		t.Fatalf("unexpected OpenSSL error %q", reason)

		return nil
	}
}

// cipherNames returns the names of cs that keep reports true for.
func cipherNames(cs []*Cipher, keep func(*Cipher) bool) []string {
	var out []string

	for _, c := range cs {
		if keep(c) {
			out = append(out, c.Name)
		}
	}

	return out
}

func anyCipher(*Cipher) bool { return true }

// notGOST keeps the suites OpenSSL knows without gost-engine.
func notGOST(c *Cipher) bool { return c.kx&(kGOST|kGOST18) == 0 }

func TestEvaluate_MatchesOpenSSLWithEngine(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		file    string
		offered bool
	}{
		{file: "engine-list.txt.gz", offered: false},
		{file: "engine-offer.txt.gz", offered: true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			for _, rec := range readGolden(t, tc.file) {
				// Arrange.
				var want error

				if rec.err != "" {
					want = goldenError(t, rec.err)
				}

				// Act.
				list, err := Evaluate(rec.rule)

				// Assert.
				if want != nil {
					if !errors.Is(err, want) {
						t.Errorf("Evaluate(%q): error %v, want %v", rec.rule, err, want)
					}

					continue
				}

				if err != nil {
					t.Errorf("Evaluate(%q): unexpected error %v", rec.rule, err)

					continue
				}

				got := list.Ciphers
				if tc.offered {
					got = list.Offered()
				}

				if names := cipherNames(got, anyCipher); !slices.Equal(names, rec.names) {
					t.Errorf("Evaluate(%q):\n got %v\nwant %v", rec.rule, names, rec.names)
				}
			}
		})
	}
}

// Without gost-engine OpenSSL knows neither the GOST suites nor the GOST
// aliases. Every rule is a stable partition of the list, so the other suites
// come out in the same order either way, which this test checks.
func TestEvaluate_MatchesOpenSSLWithoutEngine(t *testing.T) {
	t.Parallel()

	// An unknown name ends a "A+B" rule at once, a known one goes on to read
	// the next part. A GOST alias followed by a dangling '+' is therefore an
	// invalid command only when gost-engine is loaded.
	engineOnlyErrors := []string{"kGOST+"}

	for _, tc := range []struct {
		file    string
		offered bool
	}{
		{file: "plain-list.txt.gz", offered: false},
		{file: "plain-offer.txt.gz", offered: true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			for _, rec := range readGolden(t, tc.file) {
				// Arrange.
				var want error

				if rec.err != "" {
					want = goldenError(t, rec.err)
				}

				// Act.
				list, err := Evaluate(rec.rule)

				// Assert.
				if slices.Contains(engineOnlyErrors, rec.rule) {
					if !errors.Is(err, ErrInvalidCommand) {
						t.Errorf("Evaluate(%q): error %v, want %v", rec.rule, err, ErrInvalidCommand)
					}

					continue
				}

				if errors.Is(want, ErrInvalidCommand) || errors.Is(err, ErrInvalidCommand) {
					if !errors.Is(err, want) {
						t.Errorf("Evaluate(%q): error %v, want %v", rec.rule, err, want)
					}

					continue
				}

				got := list.Ciphers
				if tc.offered {
					got = list.Offered()
				}

				if names := cipherNames(got, notGOST); !slices.Equal(names, rec.names) {
					t.Errorf("Evaluate(%q) without GOST suites:\n got %v\nwant %v", rec.rule, names, rec.names)
				}
			}
		})
	}
}

func TestGolden_CoversEveryName(t *testing.T) {
	t.Parallel()

	// Arrange.
	data, err := fs.ReadFile(os.DirFS("testdata"), "cipher_strings.txt")
	if err != nil {
		t.Fatalf("read cipher strings: %v", err)
	}

	lines := strings.Split(string(data), "\n")

	// Act.
	var missing []string

	for i := range ciphers {
		if !slices.Contains(lines, ciphers[i].Name) {
			missing = append(missing, ciphers[i].Name)
		}
	}

	for i := range aliases {
		if !slices.Contains(lines, aliases[i].name) {
			missing = append(missing, aliases[i].name)
		}
	}

	// Assert.
	if len(missing) != 0 {
		t.Errorf("names without a golden record of their own: %v", missing)
	}
}

func ExampleEvaluate() {
	list, err := Evaluate("ECDHE+AESGCM:GOST2012-GOST8912-GOST8912:@SECLEVEL=3")
	if err != nil {
		fmt.Println(err)

		return
	}

	for _, c := range list.Ciphers {
		fmt.Printf("%#04x %s\n", c.ID, c.Name)
	}

	fmt.Println("offered at level", list.SecLevel)

	for _, c := range list.Offered() {
		fmt.Printf("%#04x %s\n", c.ID, c.Name)
	}

	// Output:
	// 0xc02c ECDHE-ECDSA-AES256-GCM-SHA384
	// 0xc030 ECDHE-RSA-AES256-GCM-SHA384
	// 0xc02b ECDHE-ECDSA-AES128-GCM-SHA256
	// 0xc02f ECDHE-RSA-AES128-GCM-SHA256
	// 0xff85 LEGACY-GOST2012-GOST8912-GOST8912
	// 0xc102 IANA-GOST2012-GOST8912-GOST8912
	// offered at level 3
	// 0xc02c ECDHE-ECDSA-AES256-GCM-SHA384
	// 0xc030 ECDHE-RSA-AES256-GCM-SHA384
	// 0xc02b ECDHE-ECDSA-AES128-GCM-SHA256
	// 0xc02f ECDHE-RSA-AES128-GCM-SHA256
}
