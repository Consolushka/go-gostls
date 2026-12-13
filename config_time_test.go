package gostls_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"testing"
	"time"

	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// Both fixtures contain a root (2000–2010), an intermediate (2001–2005)
// and two server leaves (2002–2004 and 2002–2006). The shorter-lived leaf
// expires alone; the longer-lived one isolates expiry of its issuer.
func loadTimeFixture(t *testing.T, name string) []*x509gost.Certificate {
	t.Helper()

	data, err := fs.ReadFile(os.DirFS("testdata/verifytime"), name+".crt")
	testutil.NoErr(t, err, "read certificate fixture")

	var certs []*x509gost.Certificate

	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509gost.ParseCertificate(block.Bytes)
		testutil.NoErr(t, err, "parse certificate fixture")

		certs = append(certs, cert)
	}

	testutil.Len(t, certs, 4, "fixture certificates")

	return certs
}

func TestConfig_Time_VerifyServerChain(t *testing.T) {
	t.Parallel()

	for _, fixture := range []struct {
		name  string
		suite string
	}{
		{"ecdsa", "ECDHE-ECDSA-AES128-GCM-SHA256"},
		{"gost", "GOST2012-GOST8912-GOST8912"},
	} {
		certs := loadTimeFixture(t, fixture.name)
		root, intermediate, short, long := certs[0], certs[1], certs[2], certs[3]
		id, ok := gostls.LookupSuiteByName(fixture.suite)
		testutil.Ok(t, ok, fixture.suite)

		for _, tt := range []struct {
			name    string
			leaf    *x509gost.Certificate
			at      time.Time
			invalid *x509gost.Certificate
			gostErr string
		}{
			{"valid leaf", short, short.Stdlib.NotBefore, nil, ""},
			{"valid intermediate", long, intermediate.Stdlib.NotAfter, nil, ""},
			{"not yet valid", short, short.Stdlib.NotBefore.Add(-time.Second), short, "certificate is not yet valid"},
			{"expired leaf", short, short.Stdlib.NotAfter.Add(time.Second), short, "certificate has expired"},
			// x509gost discards expired issuers during path building.
			{"expired intermediate", long, intermediate.Stdlib.NotAfter.Add(time.Second), intermediate,
				"no valid GOST chain"},
		} {
			t.Run(fixture.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				// Stop after normal verification, before key exchange.
				verified := errors.New("verified server chain")

				cfg := &gostls.Config{
					ServerName:   "server.example",
					CipherSuites: []uint16{id},
					Time:         func() time.Time { return tt.at },
					VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
						testutil.Len(t, chains, 1, "verified chains")
						testutil.Len(t, chains[0], 3, "verified chain")

						return verified
					},
				}
				if fixture.name == "gost" {
					cfg.GOSTRoots = []*x509gost.Certificate{root}
				} else {
					cfg.RootCAs = x509.NewCertPool()
					cfg.RootCAs.AddCert(root.Stdlib)
				}

				err := handshakeWithChain(t, cfg.Clone(), [][]byte{tt.leaf.Raw, intermediate.Raw})
				switch {
				case tt.invalid == nil:
					testutil.ErrIs(t, err, verified, "verification")
				case fixture.name == "gost":
					testutil.ErrContains(t, err, tt.gostErr, "GOST verification")
				default:
					invalid := testutil.ErrAs[x509.CertificateInvalidError](t, err, "stdlib verification")
					testutil.Equal(t, invalid.Reason, x509.Expired, "validity error")
					testutil.EqualBytes(t, invalid.Cert.Raw, tt.invalid.Raw, "invalid certificate")
					testutil.ErrContains(t, invalid, tt.at.Format(time.RFC3339), "verification time")
				}
			})
		}
	}
}

func handshakeWithChain(t *testing.T, cfg *gostls.Config, chain [][]byte) error {
	t.Helper()

	client, server := net.Pipe()
	done := make(chan struct{})

	defer func() {
		_ = client.Close()

		<-done
	}()

	go func() {
		defer close(done)
		defer drainAndClose(server)

		srv := newScriptedServer(t, server)

		_ = srv.readClientHello()
		srv.writeHandshake(buildServerHello([32]byte{}, cfg.CipherSuites[0]))
		srv.writeHandshake(buildCertificate(chain))
	}()

	return gostls.NewConn(withDeadline(client), cfg).Handshake()
}
