package connect_proxy_scheme_test

import (
	"context"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
)

// memConn is an in-memory net.Conn that replies with a canned response and
// discards writes, so benchmarks count only the dialer's own allocations.
type memConn struct {
	r strings.Reader
}

func (c *memConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *memConn) Close() error                       { return nil }
func (c *memConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *memConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *memConn) SetDeadline(t time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { return nil }

type memDialer struct{ response string }

func (d memDialer) Dial(network, addr string) (net.Conn, error) {
	c := &memConn{}
	c.r.Reset(d.response)
	return c, nil
}

// DialContext makes memDialer a proxy.ContextDialer, like proxy.Direct, so
// the benchmarks take the same path real dials do.
func (d memDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	return d.Dial(network, addr)
}

func benchmarkDial(b *testing.B, u *url.URL, response, address string) {
	b.Helper()
	d, err := connect_proxy_scheme.New(u, memDialer{response: response})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		conn, err := d.Dial("tcp", address)
		if err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
}

func BenchmarkDial(b *testing.B) {
	u := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	b.Run("plain", func(b *testing.B) {
		benchmarkDial(b, u, "HTTP/1.1 200 OK\r\n\r\n", "target.example:443")
	})
	b.Run("ip-target", func(b *testing.B) {
		benchmarkDial(b, u, "HTTP/1.1 200 OK\r\n\r\n", "192.0.2.1:443")
	})
	b.Run("basic-auth", func(b *testing.B) {
		ua := *u
		ua.User = url.UserPassword("user", "password")
		benchmarkDial(b, &ua, "HTTP/1.1 200 OK\r\n\r\n", "target.example:443")
	})
	b.Run("auth-challenge", func(b *testing.B) {
		ua := *u
		ua.User = url.UserPassword("user", "password")
		benchmarkDial(b, &ua, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n"+
			"HTTP/1.1 200 OK\r\n\r\n", "target.example:443")
	})
}

// BenchmarkTunnelRead measures reading through an established tunnel, the
// per-byte hot path. 4 KiB reads of a stream that started in the handshake
// buffer.
func BenchmarkTunnelRead(b *testing.B) {
	payload := strings.Repeat("x", 64<<10)
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: "proxy.example:3128"},
		memDialer{response: "HTTP/1.1 200 OK\r\n\r\n" + payload})
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, 4096)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		conn, err := d.Dial("tcp", "target.example:443")
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if _, err := readAll(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}

func readAll(r io.Reader, buf []byte) (int64, error) {
	var n int64
	for {
		m, err := r.Read(buf)
		n += int64(m)
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}
