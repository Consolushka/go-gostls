//nolint:testpackage // white-box: checks the unexported tables and suite attributes.
package cipherstring

import (
	"errors"
	"slices"
	"testing"
)

func TestCiphers_DescendingIDs(t *testing.T) {
	t.Parallel()

	// Arrange.
	names := make(map[string]bool, len(ciphers))

	// Act and assert.
	for i := range ciphers {
		if i > 0 && ciphers[i].ID >= ciphers[i-1].ID {
			t.Errorf("ciphers[%d] = %#04x follows %#04x; the IDs must descend", i, ciphers[i].ID, ciphers[i-1].ID)
		}

		if names[ciphers[i].Name] {
			t.Errorf("duplicate cipher name %q", ciphers[i].Name)
		}

		names[ciphers[i].Name] = true
	}

	for i := range aliases {
		if names[aliases[i].name] {
			t.Errorf("alias %q shadows or repeats another name", aliases[i].name)
		}

		names[aliases[i].name] = true
	}
}

func TestEvaluate_Errors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		rule string
		want error
	}{
		{name: "empty", rule: "", want: ErrNoCipherMatch},
		{name: "separators only", rule: ":, ;", want: ErrNoCipherMatch},
		{name: "unknown name", rule: "NOSUCH", want: ErrNoCipherMatch},
		{name: "deleted everything", rule: "HIGH:!ALL", want: ErrNoCipherMatch},
		{name: "dangling plus", rule: "HIGH+", want: ErrInvalidCommand},
		{name: "bad character", rule: "HIGH:#", want: ErrInvalidCommand},
		{name: "unknown command", rule: "HIGH:@FOO", want: ErrInvalidCommand},
		{name: "level out of range", rule: "HIGH:@SECLEVEL=6", want: ErrInvalidCommand},
		{name: "bad command before good rules", rule: "@FOO:HIGH", want: ErrInvalidCommand},
		{name: "bad character after DEFAULT", rule: "DEFAULT:_", want: ErrInvalidCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Act.
			_, err := Evaluate(tc.rule)

			// Assert.
			if !errors.Is(err, tc.want) {
				t.Errorf("Evaluate(%q): error %v, want %v", tc.rule, err, tc.want)
			}
		})
	}
}

func TestEvaluate_StopsAtNUL(t *testing.T) {
	t.Parallel()

	// Act.
	list, err := Evaluate("AES128-SHA\x00:AES256-SHA")

	// Assert.
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	if names := cipherNames(list.Ciphers, anyCipher); !slices.Equal(names, []string{"AES128-SHA"}) {
		t.Errorf("Evaluate read past the NUL byte: %v", names)
	}
}

func TestEvaluate_SecLevel(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		rule string
		want int
	}{
		{rule: "HIGH", want: DefaultSecLevel},
		{rule: "HIGH:@SECLEVEL=0", want: 0},
		{rule: "@SECLEVEL=5:HIGH:@SECLEVEL=3", want: 3},
		{rule: "DEFAULT@SECLEVEL=4", want: 4},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			t.Parallel()

			// Act.
			list, err := Evaluate(tc.rule)

			// Assert.
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}

			if list.SecLevel != tc.want {
				t.Errorf("SecLevel = %d, want %d", list.SecLevel, tc.want)
			}
		})
	}
}

func TestList_Offered_SecLevelZeroKeepsAnonymous(t *testing.T) {
	t.Parallel()

	// Arrange.
	list, err := Evaluate("aNULL:eNULL:PSK:@SECLEVEL=0")
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	// Act.
	offered := list.Offered()

	// Assert.
	for _, c := range offered {
		if c.kx&kAnyPSK != 0 {
			t.Errorf("a PSK suite is offered at level 0: %s", c.Name)
		}
	}

	if len(offered) == 0 || len(offered) == len(list.Ciphers) {
		t.Errorf("offered %d of %d suites; want the anonymous and null ones without PSK",
			len(offered), len(list.Ciphers))
	}
}

func FuzzEvaluate(f *testing.F) {
	for _, seed := range []string{
		"", "DEFAULT", "HIGH:!aNULL:!MD5", "ECDHE+AESGCM", "ALL:!EXPORT:@STRENGTH",
		"kEECDH+ECDSA+AES128:kEECDH:+kEDH", "HIGH!aNULL", "-ALL:+HIGH", "@SECLEVEL=3:ALL",
		"SUITEB128", "GOST2012-GOST8912-GOST8912:kGOST18", "HIGH+", "AES128-SHA\x00x",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, rule string) {
		list, err := Evaluate(rule)
		if err != nil {
			if !errors.Is(err, ErrInvalidCommand) && !errors.Is(err, ErrNoCipherMatch) {
				t.Fatalf("Evaluate(%q): unexpected error %v", rule, err)
			}

			return
		}

		if len(list.Ciphers) == 0 {
			t.Fatalf("Evaluate(%q) succeeded with an empty list", rule)
		}

		if list.SecLevel < 0 || list.SecLevel > maxSecLevel {
			t.Fatalf("Evaluate(%q): security level %d", rule, list.SecLevel)
		}

		seen := make(map[uint16]bool, len(list.Ciphers))
		for _, c := range list.Ciphers {
			if seen[c.ID] {
				t.Fatalf("Evaluate(%q) lists %s twice", rule, c.Name)
			}

			seen[c.ID] = true
		}

		for _, c := range list.Offered() {
			if !seen[c.ID] {
				t.Fatalf("Evaluate(%q) offers %s, which is not in the list", rule, c.Name)
			}
		}
	})
}
