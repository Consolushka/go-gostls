package gostls_test

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// Compare both ends of one handshake in memory. Never print either key log,
// even on failure.
func TestConfig_KeyLogWriter_MatchesCryptoTLS(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	client, server := net.Pipe()

	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	testutil.NoErr(t, client.SetDeadline(time.Now().Add(5*time.Second)), "pipe deadline")

	var clientLog, serverLog bytes.Buffer

	peer := tls.Server(server, &tls.Config{ //nolint:gosec // Pin the peer to TLS 1.2 for the NSS format under test.
		Certificates: []tls.Certificate{{Certificate: [][]byte{testServerCertDER}, PrivateKey: testServerKey}},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		KeyLogWriter: &serverLog,
	})
	done := make(chan error, 1)

	go func() { done <- peer.HandshakeContext(t.Context()) }()

	conn := gostls.NewConn(client, &gostls.Config{
		RootCAs:      rootCAsForTest(t),
		ServerName:   "test.example.com",
		KeyLogWriter: &clientLog,
	})
	testutil.NoErr(t, conn.Handshake(), "client handshake")
	testutil.NoErr(t, <-done, "server handshake")
	testutil.NoErr(t, conn.Handshake(), "repeat handshake")

	if !regexp.MustCompile(`^CLIENT_RANDOM [0-9a-f]{64} [0-9a-f]{96}\n$`).Match(clientLog.Bytes()) {
		t.Fatal("expected exactly one NSS TLS 1.2 key log line")
	}

	if !bytes.Equal(clientLog.Bytes(), serverLog.Bytes()) {
		t.Fatal("client key log does not match the crypto/tls server's key log")
	}
}

type failingKeyLogWriter struct {
	err   error
	calls int
}

func (w *failingKeyLogWriter) Write(p []byte) (int, error) {
	w.calls++

	return len(p) - 1, w.err
}

func TestConfig_KeyLogWriter_WriteFailure(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)
	t.Cleanup(func() { _ = ln.Close() })

	for _, tt := range []struct {
		name string
		err  error
		want error
	}{
		{"writer error", io.ErrClosedPipe, io.ErrClosedPipe},
		{"short write", nil, io.ErrShortWrite},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", ln.Addr().String())
			testutil.NoErr(t, err, "dial")

			writer := &failingKeyLogWriter{err: tt.err}
			conn := gostls.NewConn(raw, &gostls.Config{
				RootCAs:      rootCAsForTest(t),
				ServerName:   "test.example.com",
				KeyLogWriter: writer,
			})

			defer func() { _ = conn.Close() }()

			testutil.ErrIs(t, conn.Handshake(), tt.want, "handshake")
			testutil.ErrIs(t, conn.Handshake(), tt.want, "repeat handshake")
			testutil.Equal(t, writer.calls, 1, "key log write attempts")

			if conn.ConnectionState().HandshakeComplete {
				t.Fatal("handshake complete despite key log write failure")
			}
		})
	}
}

func TestConfig_KeyLogWriter_Concurrent(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)

	defer func() { _ = ln.Close() }()

	// Deliberately unsynchronised: -race checks that even independent configs
	// sharing a writer cannot call Write concurrently.
	var log bytes.Buffer

	cfg := &gostls.Config{RootCAs: rootCAsForTest(t), ServerName: "test.example.com", KeyLogWriter: &log}
	other := &gostls.Config{RootCAs: cfg.RootCAs, ServerName: cfg.ServerName, KeyLogWriter: &log}
	configs := []*gostls.Config{cfg, cfg, cfg.Clone(), other}

	var wg sync.WaitGroup

	for _, config := range configs {
		wg.Go(func() {
			conn, err := gostls.Dial("tcp", ln.Addr().String(), config)
			if err != nil {
				t.Errorf("Dial: %v", err)

				return
			}

			_ = conn.Close()
		})
	}

	wg.Wait()
	testutil.Equal(t, bytes.Count(log.Bytes(), []byte("\n")), len(configs), "key log lines")
}
