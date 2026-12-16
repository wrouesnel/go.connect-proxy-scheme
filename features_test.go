package connect_proxy_scheme_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

// testTLS returns a server config and a client pool trusting it. The
// certificate is valid for 127.0.0.1 and example.com.
func testTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12}, pool
}

func dialWith(t *testing.T, u *url.URL, address string, opts ...connect_proxy_scheme.Option) (net.Conn, error) {
	t.Helper()
	d, err := connect_proxy_scheme.New(u, proxy.Direct, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.DialContext(ctx, "tcp", address)
}

func TestTLSProxy(t *testing.T) {
	serverTLS, pool := testTLS(t)
	u := startFakeProxy(t, &fakeProxy{tls: serverTLS, greeting: "over tls"})

	conn, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatalf("dial through TLS proxy: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "over tls")

	nc, ok := conn.(interface{ NetConn() net.Conn })
	if !ok {
		t.Fatal("tunnel has no NetConn method")
	}
	if _, ok := nc.NetConn().(*tls.Conn); !ok {
		t.Fatalf("NetConn() = %T, want *tls.Conn", nc.NetConn())
	}
}

func TestTLSProxyServerNameOverride(t *testing.T) {
	serverTLS, pool := testTLS(t)
	u := startFakeProxy(t, &fakeProxy{tls: serverTLS, greeting: "x"})

	// The certificate is not valid for "wrong.invalid".
	_, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithTLS(&tls.Config{RootCAs: pool, ServerName: "wrong.invalid", MinVersion: tls.VersionTLS12}))
	if err == nil {
		t.Fatal("dial with mismatched ServerName succeeded")
	}
	conn, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithTLS(&tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatalf("dial with ServerName example.com: %v", err)
	}
	conn.Close()
}

func TestTLSProxyUntrustedFails(t *testing.T) {
	serverTLS, _ := testTLS(t)
	u := startFakeProxy(t, &fakeProxy{tls: serverTLS})

	_, err := dialWith(t, u, "target.example:22")
	if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("dial to untrusted TLS proxy: err = %v, want a TLS handshake error", err)
	}
}

func TestTLSConfigIsCloned(t *testing.T) {
	serverTLS, pool := testTLS(t)
	u := startFakeProxy(t, &fakeProxy{tls: serverTLS, greeting: "x"})

	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	conn, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithTLS(cfg))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if cfg.ServerName != "" {
		t.Fatalf("caller's tls.Config was modified: ServerName = %q", cfg.ServerName)
	}
}

func TestRegisteredHTTPSScheme(t *testing.T) {
	serverTLS, _ := testTLS(t)
	u := startFakeProxy(t, &fakeProxy{tls: serverTLS})
	proxy.RegisterDialerType("https", connect_proxy_scheme.ConnectProxy)

	d, err := proxy.FromURL(u, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	// Default config: the test certificate is untrusted, so the TLS handshake
	// must be attempted and fail.
	_, err = d.Dial("tcp", "target.example:22")
	if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("err = %v, want a TLS handshake error", err)
	}
}

func TestWithProxyAuthOverridesURL(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("opt", "pw"), greeting: "x"})
	u.User = url.UserPassword("url", "wrong")

	conn, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithProxyAuth(connect_proxy_scheme.AuthBasic("opt", "pw")))
	if err != nil {
		t.Fatalf("dial with WithProxyAuth: %v", err)
	}
	conn.Close()
}

func TestRemoteAddrIsTarget(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{})

	conn, err := dialWith(t, u, "192.0.2.7:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tcp, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || tcp.String() != "192.0.2.7:443" {
		t.Fatalf("RemoteAddr() = %#v, want *net.TCPAddr 192.0.2.7:443", conn.RemoteAddr())
	}
	pa, ok := conn.(interface{ ProxyAddr() net.Addr })
	if !ok || pa.ProxyAddr().String() != u.Host {
		t.Fatalf("ProxyAddr() should be the proxy %s", u.Host)
	}

	conn6, err := dialWith(t, u, "[2001:db8::1]:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn6.Close()
	if got := conn6.RemoteAddr().String(); got != "[2001:db8::1]:22" {
		t.Fatalf("RemoteAddr() = %s, want [2001:db8::1]:22", got)
	}

	connName, err := dialWith(t, u, "host.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	defer connName.Close()
	addr := connName.RemoteAddr()
	if _, ok := addr.(connect_proxy_scheme.TunnelAddr); !ok || addr.String() != "host.example:8443" || addr.Network() != "tcp" {
		t.Fatalf("RemoteAddr() = %#v, want TunnelAddr host.example:8443", addr)
	}
}

func TestCloseWrite(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{})

	conn, err := dialWith(t, u, "target.example:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("tunnel has no CloseWrite method")
	}
	if _, err := io.WriteString(conn, "bye"); err != nil {
		t.Fatal(err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// The echo proxy sees EOF, echoes what it got, and closes.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "bye" {
		t.Fatalf("after CloseWrite read %q, %v; want \"bye\"", got, err)
	}
}

// pipeConn is a net.Conn without CloseWrite.
type pipeConn struct{ net.Conn }

type pipeDialer struct{ addr string }

func (d pipeDialer) Dial(network, addr string) (net.Conn, error) {
	c, err := net.Dial(network, d.addr)
	return pipeConn{c}, err
}

func TestCloseWriteUnsupported(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{})
	d, err := connect_proxy_scheme.New(u, pipeDialer{addr: u.Host})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", "target.example:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite on a conn without it: err = %v, want ErrUnsupported", err)
	}
}

// plainDialer only implements proxy.Dialer, exercising the non-context path.
type plainDialer struct{ delay time.Duration }

func (d plainDialer) Dial(network, addr string) (net.Conn, error) {
	time.Sleep(d.delay)
	return net.Dial(network, addr)
}

func TestNonContextParentDialer(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{greeting: "plain"})
	d, err := connect_proxy_scheme.New(u, plainDialer{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", "target.example:22")
	if err != nil {
		t.Fatalf("Dial with a plain parent dialer: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "plain")
}

func TestNonContextParentDialerCancelled(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{})
	d, err := connect_proxy_scheme.New(u, plainDialer{delay: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", "target.example:22"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestUnsupportedNetwork(t *testing.T) {
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: "127.0.0.1:1"}, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Dial("udp", "target.example:53"); err == nil {
		t.Fatal("udp dial succeeded")
	}
}

func TestProxyUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	_, err = dialWith(t, &url.URL{Scheme: "http", Host: addr}, "target.example:22")
	if err == nil || !strings.Contains(err.Error(), "failed dialing to proxy") {
		t.Fatalf("err = %v, want a proxy dial error", err)
	}
}

func TestProxyErrorResponses(t *testing.T) {
	cases := []struct {
		name, raw, want string
		auth            bool
	}{
		{"forbidden", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "403", false},
		{"407 without credentials", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n", "407", false},
		{"407 with another scheme", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate abc\r\n\r\n", "expected 'Basic'", true},
		{"garbage", "not http\r\n\r\n", "failed reading response", false},
		{"closed early", "HTTP/1.1 200", "failed reading response", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := startFakeProxy(t, &fakeProxy{raw: tc.raw})
			var opts []connect_proxy_scheme.Option
			if tc.auth {
				opts = append(opts, connect_proxy_scheme.WithProxyAuth(connect_proxy_scheme.AuthBasic("a", "b")))
			}
			_, err := dialWith(t, u, "target.example:22", opts...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestDefaultPorts(t *testing.T) {
	// Nothing listens on these; the error names the address that was dialled.
	for scheme, port := range map[string]string{"http": "8080", "https": "443"} {
		d, err := connect_proxy_scheme.New(&url.URL{Scheme: scheme, Host: "127.0.0.1"}, refusingDialer{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.Dial("tcp", "target.example:22")
		if err == nil || !strings.Contains(err.Error(), "127.0.0.1:"+port) {
			t.Fatalf("%s: err = %v, want it to name port %s", scheme, err, port)
		}
	}
}

type refusingDialer struct{}

func (refusingDialer) Dial(network, addr string) (net.Conn, error) {
	return nil, errors.New("refused " + addr)
}

// collectSink returns a loopback TCP conn and a function returning what its
// far end received once the conn is closed.
func collectSink(t *testing.T) (net.Conn, func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			got <- ""
			return
		}
		b, _ := io.ReadAll(c)
		c.Close()
		got <- string(b)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return conn, func() string { conn.Close(); return <-got }
}

func TestCopyFromTunnelIncludesBufferedBytes(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{greeting: "greeting:"})
	conn, err := dialWith(t, u, "target.example:22")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "echoed"); err != nil {
		t.Fatal(err)
	}
	_ = conn.(interface{ CloseWrite() error }).CloseWrite()

	dst, received := collectSink(t)
	n, err := io.Copy(dst, conn)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := received(); got != "greeting:echoed" || n != int64(len(got)) {
		t.Fatalf("copied %d bytes %q, want \"greeting:echoed\"", n, got)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestCopyFromTunnelWriteError(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{greeting: "greeting"})
	conn, err := dialWith(t, u, "target.example:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.(io.WriterTo).WriteTo(failingWriter{}); err == nil {
		t.Fatal("WriteTo a failing writer succeeded")
	}
}

func TestCopyIntoTunnel(t *testing.T) {
	serverTLS, pool := testTLS(t)
	for name, u := range map[string]*url.URL{
		"tcp": startFakeProxy(t, &fakeProxy{}),
		"tls": startFakeProxy(t, &fakeProxy{tls: serverTLS}), // *tls.Conn has no ReadFrom
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := dialWith(t, u, "target.example:22", connect_proxy_scheme.WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := io.Copy(conn, strings.NewReader("abc")); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.(io.ReaderFrom).ReadFrom(io.LimitReader(strings.NewReader("def"), 3)); err != nil {
				t.Fatal(err)
			}
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, err := io.ReadAll(conn)
			if err != nil || string(got) != "abcdef" {
				t.Fatalf("echo = %q, %v; want \"abcdef\"", got, err)
			}
		})
	}
}
