// Package cipherstring evaluates OpenSSL cipher strings ("HIGH:!aNULL",
// "ECDHE+AESGCM:@STRENGTH", ...) the way OpenSSL 3.0 does.
//
// The evaluation is a port of ssl_create_cipher_list() and
// ssl_cipher_process_rulestr() from ssl/ssl_ciph.c of OpenSSL 3.0.22, run
// over that release's TLS 1.2 cipher table with gost-engine loaded. It
// covers every TLS 1.2 suite OpenSSL knows, not only the ones go-gostls
// implements, so that the order of the result and the suites the caller
// loses can both be told exactly. TLS 1.3 suites are configured apart from
// the cipher string in OpenSSL (SSL_CTX_set_ciphersuites) and are not part
// of the table.
package cipherstring

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidCommand reports a cipher string OpenSSL rejects as malformed:
	// a character that cannot start a name, a dangling '+', or an unknown or
	// out-of-range '@' command.
	ErrInvalidCommand = errors.New("invalid command")

	// ErrNoCipherMatch reports a cipher string that selects no cipher suite.
	ErrNoCipherMatch = errors.New("no cipher match")
)

// Security levels (SSL_CTX_set_security_level). DefaultSecLevel is the level
// the Debian and Ubuntu OpenSSL packages are built with; upstream builds
// default to 1. The two select the same suites from the OpenSSL 3.0 table.
const (
	DefaultSecLevel = 2
	maxSecLevel     = 5
)

// Minimum strength in bits for each security level (ssl_get_security_level_bits).
const (
	level1Bits = 80
	level2Bits = 112
	level3Bits = 128
	level4Bits = 192
	level5Bits = 256

	// sha1Bits is the security OpenSSL credits an HMAC-SHA1 suite with.
	sha1Bits = 160

	// noRC4Level is the first level that refuses RC4.
	noRC4Level = 2
	// forwardSecrecyLevel is the first level that demands forward secrecy.
	forwardSecrecyLevel = 3
)

// defaultRule is OSSL_default_cipher_list(), applied when a cipher string
// starts with "DEFAULT".
const defaultRule = "ALL:!COMPLEMENTOFDEFAULT:!eNULL"

// List is the result of Evaluate.
type List struct {
	// Ciphers is the cipher list in preference order, as SSL_get_ciphers()
	// returns it minus the TLS 1.3 suites.
	Ciphers []*Cipher
	// SecLevel is the security level of the last "@SECLEVEL=n" command in
	// the string, or DefaultSecLevel.
	SecLevel int
}

// Offered returns the suites of l that an OpenSSL TLS 1.2 client puts in its
// ClientHello, in order: SSL_get1_supported_ciphers() with the client's
// defaults, as `openssl ciphers -s -tls1_2` prints it. That drops the PSK and
// SRP suites, which need a callback go-gostls does not have, and the suites
// below l.SecLevel.
func (l List) Offered() []*Cipher {
	out := make([]*Cipher, 0, len(l.Ciphers))

	for _, c := range l.Ciphers {
		if c.offered(l.SecLevel) {
			out = append(out, c)
		}
	}

	return out
}

// offered reports whether a client at the given security level offers c
// (ssl_cipher_disabled with ssl_security_default_callback).
func (c *Cipher) offered(level int) bool {
	if c.kx&(kAnyPSK|kSRP) != 0 || c.auth&(aPSK|aSRP) != 0 {
		return false
	}

	if level == 0 {
		return true
	}

	minBits := secLevelBits(level)

	switch {
	case c.bits < minBits:
		return false
	case c.auth&aNULL != 0:
		return false
	case c.mac&mMD5 != 0:
		return false
	case minBits > sha1Bits && c.mac&mSHA1 != 0:
		return false
	case level >= noRC4Level && c.enc == eRC4:
		return false
	case level >= forwardSecrecyLevel && c.kx&(kDHE|kECDHE|kDHEPSK|kECDHEPSK) == 0:
		return false
	default:
		return true
	}
}

// secLevelBits returns the minimum strength of a security level in 1..5.
func secLevelBits(level int) int {
	bits := [...]int{0, level1Bits, level2Bits, level3Bits, level4Bits, level5Bits}

	return bits[min(level, maxSecLevel)]
}

// Evaluate evaluates an OpenSSL cipher string (SSL_CTX_set_cipher_list). It
// fails with ErrInvalidCommand where OpenSSL reports "invalid command" and
// with ErrNoCipherMatch where it reports "no cipher match". Names OpenSSL
// does not know are ignored, as OpenSSL ignores them.
func Evaluate(rule string) (List, error) {
	// OpenSSL reads a C string: anything after a NUL byte is not seen.
	rule, _, _ = strings.Cut(rule, "\x00")
	rule = suiteBRule(rule)

	eval := newState()

	if rest, ok := strings.CutPrefix(rule, "DEFAULT"); ok {
		err := eval.process(defaultRule)
		if err != nil {
			return List{}, err
		}

		rule = strings.TrimPrefix(rest, ":")
	}

	err := eval.process(rule)
	if err != nil {
		return List{}, err
	}

	var out []*Cipher

	for n := eval.list.head; n != nil; n = n.next {
		if n.active {
			out = append(out, n.cipher)
		}
	}

	if len(out) == 0 {
		return List{}, ErrNoCipherMatch
	}

	return List{Ciphers: out, SecLevel: eval.secLevel}, nil
}

// suiteBRule replaces a cipher string that starts with a Suite B keyword by
// the suites of that profile (check_suiteb_cipher_list). The rest of the
// string is dropped, as OpenSSL drops it.
func suiteBRule(rule string) string {
	switch {
	case strings.HasPrefix(rule, "SUITEB128ONLY"):
		return "ECDHE-ECDSA-AES128-GCM-SHA256"
	case strings.HasPrefix(rule, "SUITEB128C2"), strings.HasPrefix(rule, "SUITEB192"):
		return "ECDHE-ECDSA-AES256-GCM-SHA384"
	case strings.HasPrefix(rule, "SUITEB128"):
		return "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384"
	default:
		return rule
	}
}

// action is what a rule does to the suites it selects.
type action int

const (
	opAdd     action = iota // Append inactive suites to the end and enable them.
	opKill                  // '!': remove for good.
	opDel                   // '-': disable, keeping the place for a later add.
	opOrd                   // '+': move enabled suites to the end.
	opSpecial               // '@': a command.
	opBump                  // Move enabled suites to the front (internal only).
)

// node is one suite in the working list (CIPHER_ORDER).
type node struct {
	cipher     *Cipher
	active     bool
	prev, next *node
}

// cipherList is the doubly linked working list. Every rule is a stable
// partition of it, which is why the order of the input table breaks ties.
type cipherList struct {
	head, tail *node
}

// appendTail moves n to the end of the list (ll_append_tail).
func (l *cipherList) appendTail(n *node) {
	if n == l.tail {
		return
	}

	if n == l.head {
		l.head = n.next
	}

	if n.prev != nil {
		n.prev.next = n.next
	}

	if n.next != nil {
		n.next.prev = n.prev
	}

	l.tail.next = n
	n.prev = l.tail
	n.next = nil
	l.tail = n
}

// appendHead moves n to the front of the list (ll_append_head).
func (l *cipherList) appendHead(n *node) {
	if n == l.head {
		return
	}

	if n == l.tail {
		l.tail = n.prev
	}

	if n.next != nil {
		n.next.prev = n.prev
	}

	if n.prev != nil {
		n.prev.next = n.next
	}

	l.head.prev = n
	n.next = l.head
	n.prev = nil
	l.head = n
}

// remove unlinks n for good (the CIPHER_KILL branch).
func (l *cipherList) remove(n *node) {
	if l.head == n {
		l.head = n.next
	}

	if l.tail == n {
		l.tail = n.prev
	}

	n.active = false

	if n.next != nil {
		n.next.prev = n.prev
	}

	if n.prev != nil {
		n.prev.next = n.next
	}

	n.next = nil
	n.prev = nil
}

// selector is the pattern a rule matches suites against. A zero field
// matches anything.
type selector struct {
	id                 uint16
	hasID              bool
	kx, auth, enc, mac uint32
	minVersion         uint16
	strength           uint32
}

// matches reports whether c matches s (the selection in ssl_cipher_apply_rule).
func (s *selector) matches(c *Cipher) bool {
	switch {
	case s.hasID && s.id != c.ID:
		return false
	case s.kx != 0 && s.kx&c.kx == 0:
		return false
	case s.auth != 0 && s.auth&c.auth == 0:
		return false
	case s.enc != 0 && s.enc&c.enc == 0:
		return false
	case s.mac != 0 && s.mac&c.mac == 0:
		return false
	case s.minVersion != 0 && s.minVersion != c.minVersion:
		return false
	case s.strength&strongMask != 0 && s.strength&strongMask&c.strength == 0:
		return false
	case s.strength&defaultMask != 0 && s.strength&defaultMask&c.strength == 0:
		return false
	default:
		return true
	}
}

// apply applies act to every suite s matches, or, when bits is not negative,
// to every suite of that strength (ssl_cipher_apply_rule).
func (l *cipherList) apply(s selector, act action, bits int) {
	// Deleting walks backwards so that the deleted suites keep their order
	// at the front, where a later add finds them.
	reverse := act == opDel || act == opBump

	next, last := l.head, l.tail
	if reverse {
		next, last = l.tail, l.head
	}

	var curr *node

	for curr != last {
		curr = next
		if curr == nil {
			break
		}

		if reverse {
			next = curr.prev
		} else {
			next = curr.next
		}

		if bits >= 0 {
			if curr.cipher.bits != bits {
				continue
			}
		} else if !s.matches(curr.cipher) {
			continue
		}

		l.perform(curr, act)
	}
}

// perform applies act to one selected suite.
func (l *cipherList) perform(n *node, act action) {
	switch act {
	case opAdd:
		if !n.active {
			l.appendTail(n)

			n.active = true
		}
	case opOrd:
		if n.active {
			l.appendTail(n)
		}
	case opDel:
		if n.active {
			l.appendHead(n)

			n.active = false
		}
	case opBump:
		if n.active {
			l.appendHead(n)
		}
	case opKill:
		l.remove(n)
	case opSpecial:
		// Commands are not applied to suites.
	}
}

// sortByStrength moves the enabled suites into descending order of strength,
// keeping the order within each strength (ssl_cipher_strength_sort).
func (l *cipherList) sortByStrength() {
	maxBits := 0

	for n := l.head; n != nil; n = n.next {
		if n.active && n.cipher.bits > maxBits {
			maxBits = n.cipher.bits
		}
	}

	used := make([]bool, maxBits+1)

	for n := l.head; n != nil; n = n.next {
		if n.active {
			used[n.cipher.bits] = true
		}
	}

	for bits := maxBits; bits >= 0; bits-- {
		if used[bits] {
			l.apply(selector{}, opOrd, bits)
		}
	}
}

// state is one evaluation in progress.
type state struct {
	nodes    []node
	list     cipherList
	secLevel int
}

// newState collects the usable suites and puts them in OpenSSL's default
// preference order, all disabled, as ssl_create_cipher_list() does before it
// reads the cipher string.
func newState() *state {
	eval := &state{nodes: make([]node, 0, len(ciphers)), secLevel: DefaultSecLevel}

	for i := range ciphers {
		if ciphers[i].enc&eDisabled == 0 {
			eval.nodes = append(eval.nodes, node{cipher: &ciphers[i]})
		}
	}

	for i := range eval.nodes {
		if i > 0 {
			eval.nodes[i].prev = &eval.nodes[i-1]
		}

		if i < len(eval.nodes)-1 {
			eval.nodes[i].next = &eval.nodes[i+1]
		}
	}

	eval.list.head = &eval.nodes[0]
	eval.list.tail = &eval.nodes[len(eval.nodes)-1]

	order := &eval.list

	// Prefer ephemeral ECDH, and ECDSA over RSA within it.
	order.apply(selector{kx: kECDHE, auth: aECDSA}, opAdd, -1)
	order.apply(selector{kx: kECDHE}, opAdd, -1)
	order.apply(selector{kx: kECDHE}, opDel, -1)

	// Within each strength, prefer GCM over ChaCha20, and AES in general.
	order.apply(selector{enc: eAESGCM}, opAdd, -1)
	order.apply(selector{enc: eCHACHA20POLY1305}, opAdd, -1)
	order.apply(selector{enc: eAES ^ eAESGCM}, opAdd, -1)

	// Everything else, then the unwanted ones to the end.
	order.apply(selector{}, opAdd, -1)
	order.apply(selector{mac: mMD5}, opOrd, -1)
	order.apply(selector{auth: aNULL}, opOrd, -1)
	order.apply(selector{kx: kRSA}, opOrd, -1)
	order.apply(selector{kx: kPSK}, opOrd, -1)
	order.apply(selector{enc: eRC4}, opOrd, -1)

	order.sortByStrength()

	// Prefer TLS 1.2 suites, then, regardless of strength:
	// (EC)DHE with AEAD > (EC)DHE > other AEAD > the rest.
	order.apply(selector{minVersion: tls12}, opBump, -1)
	order.apply(selector{mac: mAEAD}, opBump, -1)
	order.apply(selector{kx: kDHE | kECDHE}, opBump, -1)
	order.apply(selector{kx: kDHE | kECDHE, mac: mAEAD}, opBump, -1)

	// Disable everything, keeping the order.
	order.apply(selector{}, opDel, -1)

	return eval
}

// entry is a name the cipher string can use: a suite or an alias.
type entry struct {
	cipher *Cipher
	sel    selector
}

// lookup finds a suite or alias by its exact, case-sensitive name. Like
// ssl_cipher_collect_aliases(), it does not know the suites and aliases that
// rely only on ciphers OpenSSL 3.0 cannot load.
func lookup(name string) (entry, bool) {
	for i := range ciphers {
		c := &ciphers[i]
		if c.Name == name && c.enc&eDisabled == 0 {
			return entry{cipher: c, sel: selector{
				kx: c.kx, auth: c.auth, enc: c.enc, mac: c.mac, strength: c.strength,
			}}, true
		}
	}

	for i := range aliases {
		a := &aliases[i]
		if a.name == name && (a.enc == 0 || a.enc&^eDisabled != 0) {
			return entry{sel: selector{
				kx: a.kx, auth: a.auth, enc: a.enc, mac: a.mac, minVersion: a.minVersion, strength: a.strength,
			}}, true
		}
	}

	return entry{}, false
}

// combine narrows s by the next part of a "A+B" rule. It returns false when
// the parts exclude each other, which voids the rule.
func (s *selector) combine(ent entry) bool {
	ok := true

	s.kx, ok = intersect(s.kx, ent.sel.kx, ok)
	s.auth, ok = intersect(s.auth, ent.sel.auth, ok)
	s.enc, ok = intersect(s.enc, ent.sel.enc, ok)
	s.mac, ok = intersect(s.mac, ent.sel.mac, ok)

	if !ok {
		return false
	}

	if strong := ent.sel.strength & strongMask; strong != 0 {
		if s.strength&strongMask != 0 {
			s.strength &= strong | ^strongMask
			if s.strength&strongMask == 0 {
				return false
			}
		} else {
			// OpenSSL assigns rather than merges here, dropping a default
			// bit an earlier part set.
			s.strength = strong
		}
	}

	if def := ent.sel.strength & defaultMask; def != 0 {
		if s.strength&defaultMask != 0 {
			s.strength &= def | ^defaultMask
			if s.strength&defaultMask == 0 {
				return false
			}
		} else {
			s.strength |= def
		}
	}

	if ent.cipher != nil {
		// A suite name selects that suite; its version is not part of the
		// pattern.
		s.id, s.hasID = ent.cipher.ID, true

		return true
	}

	if ent.sel.minVersion != 0 {
		if s.minVersion != 0 && s.minVersion != ent.sel.minVersion {
			return false
		}

		s.minVersion = ent.sel.minVersion
	}

	return true
}

// intersect narrows the mask cur by next. ok turns false once a narrowed mask
// is empty and stays false.
func intersect(cur, next uint32, ok bool) (uint32, bool) {
	switch {
	case !ok || next == 0:
		return cur, ok
	case cur == 0:
		return next, true
	default:
		cur &= next
		return cur, cur != 0
	}
}

// isSeparator reports whether ch separates rules (ITEM_SEP).
func isSeparator(ch byte) bool {
	return ch == ':' || ch == ' ' || ch == ';' || ch == ','
}

// isNameByte reports whether ch can appear in a suite or alias name.
func isNameByte(ch byte) bool {
	return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' ||
		ch == '-' || ch == '.' || ch == '='
}

// at returns rule[i], or 0 past its end, like reading a C string.
func at(rule string, i int) byte {
	if i < len(rule) {
		return rule[i]
	}

	return 0
}

// process applies the rules of a cipher string (ssl_cipher_process_rulestr).
func (st *state) process(rule string) error {
	var failed error

	for i := 0; i < len(rule); {
		char := rule[i]
		if isSeparator(char) {
			i++
			continue
		}

		act := opAdd

		switch char {
		case '-':
			act = opDel
		case '+':
			act = opOrd
		case '!':
			act = opKill
		case '@':
			act = opSpecial
		}

		if act != opAdd {
			i++
		}

		name, sel, found, next, err := parseRule(rule, i, act)
		if err != nil {
			return err
		}

		i = next

		if act != opSpecial && found {
			// The next rule starts right where this one ended, separator or
			// not: OpenSSL reads "HIGH!aNULL" as "HIGH:!aNULL".
			st.list.apply(sel, act, -1)

			continue
		}

		if act == opSpecial {
			err = st.command(name)
			if err != nil && failed == nil {
				// OpenSSL reads the rest of the string before it fails.
				failed = err
			}
		}

		// Skip whatever is left of an ignored rule or a command.
		for i < len(rule) && !isSeparator(rule[i]) {
			i++
		}
	}

	return failed
}

// parseRule reads one rule starting at i, after its operator: either a
// command name or a sequence of names joined by '+'. It returns the first
// name read, the combined selector, whether every name was known and
// compatible, and the position after the part it consumed.
func parseRule(rule string, i int, act action) (string, selector, bool, int, error) {
	var (
		sel   selector
		first string
	)

	for {
		start := i
		for isNameByte(at(rule, i)) {
			i++
		}

		name := rule[start:i]
		if name == "" {
			return "", selector{}, false, i, fmt.Errorf("%w at offset %d of %q", ErrInvalidCommand, start, rule)
		}

		if first == "" {
			first = name
		}

		if act == opSpecial {
			return first, sel, false, i, nil
		}

		multi := at(rule, i) == '+'
		if multi {
			i++
		}

		ent, ok := lookup(name)
		if !ok {
			return first, sel, false, i, nil
		}

		// Only the last part of a combination can name the suite.
		sel.hasID = false

		if !sel.combine(ent) {
			return first, sel, false, i, nil
		}

		if !multi {
			return first, sel, true, i, nil
		}
	}
}

// command runs an '@' command.
func (st *state) command(name string) error {
	switch {
	case name == "STRENGTH":
		st.list.sortByStrength()

		return nil
	case len(name) == len("SECLEVEL=n") && strings.HasPrefix(name, "SECLEVEL="):
		level := int(name[len(name)-1]) - '0'
		if level < 0 || level > maxSecLevel {
			return fmt.Errorf("%w: @%s", ErrInvalidCommand, name)
		}

		st.secLevel = level

		return nil
	default:
		return fmt.Errorf("%w: @%s", ErrInvalidCommand, name)
	}
}
