package connect_proxy_scheme_test

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

// countingDialer dials addr directly for its first n dials, then fails.
type countingDialer struct {
	n     int32
	calls atomic.Int32
}

func (d *countingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.calls.Add(1) > d.n {
		return nil, errors.New("no more dials")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, addr)
}

func (d *countingDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func TestRedialAfterChallengeFails(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("bob", "pw"), challengeFirst: true, closeOnChallenge: true})
	u.User = url.UserPassword("bob", "pw")
	d, err := connect_proxy_scheme.New(u, &countingDialer{n: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Dial("tcp", "target.example:22"); err == nil || !strings.Contains(err.Error(), "no more dials") {
		t.Fatalf("err = %v, want the redial's error", err)
	}
}

func TestRetryAfterChallengeFails(t *testing.T) {
	// A 407 without Connection: close, after which the proxy hangs up anyway.
	u := startFakeProxy(t, &fakeProxy{raw: "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n"})

	_, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithProxyAuth(connect_proxy_scheme.AuthBasic("a", "b")))
	if err == nil || !strings.Contains(err.Error(), "http_tunnel: failed") {
		t.Fatalf("err = %v, want the retry to fail", err)
	}
}

// brokenConn fails every write.
type brokenConn struct{ net.Conn }

func (brokenConn) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }
func (brokenConn) Close() error              { return nil }

type brokenDialer struct{}

func (brokenDialer) Dial(network, addr string) (net.Conn, error) { return brokenConn{}, nil }

func TestRequestWriteFails(t *testing.T) {
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: "proxy.example:3128"}, brokenDialer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Dial("tcp", "target.example:22"); err == nil || !strings.Contains(err.Error(), "failed writing request") {
		t.Fatalf("err = %v, want a write error", err)
	}
}

// lateConn records whether it was closed.
type lateConn struct {
	net.Conn
	closed chan struct{}
}

func (c lateConn) Close() error { close(c.closed); return nil }

// lateDialer succeeds, but only after release is closed.
type lateDialer struct {
	release chan struct{}
	conn    lateConn
}

func (d lateDialer) Dial(network, addr string) (net.Conn, error) {
	<-d.release
	return d.conn, nil
}

func TestLateConnIsClosedAfterCancel(t *testing.T) {
	ld := lateDialer{release: make(chan struct{}), conn: lateConn{closed: make(chan struct{})}}
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: "proxy.example:3128"}, ld)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialContext(ctx, "tcp", "target.example:22"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}

	close(ld.release) // the parent dial now succeeds, too late
	select {
	case <-ld.conn.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("connection that arrived after cancellation was not closed")
	}
}

var _ proxy.ContextDialer = (*countingDialer)(nil)
