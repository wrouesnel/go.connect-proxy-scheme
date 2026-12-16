package connect_proxy_scheme_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

// captureProxy records the raw bytes of each request head it receives, and
// answers 200.
func captureProxy(t *testing.T) (*url.URL, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	heads := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var head strings.Builder
				for {
					line, err := br.ReadString('\n')
					head.WriteString(line)
					if err != nil || line == "\r\n" {
						break
					}
				}
				heads <- head.String()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			}()
		}
	}()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}, heads
}

// netHTTPConnect is the request net/http writes for a CONNECT to address.
func netHTTPConnect(t *testing.T, address, auth string) string {
	t.Helper()
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestRequestMatchesNetHTTP(t *testing.T) {
	u, heads := captureProxy(t)
	for _, tc := range []struct {
		name, address string
		user          *url.Userinfo
		auth          string
	}{
		{"hostname", "target.example:443", nil, ""},
		{"ipv4", "192.0.2.1:22", nil, ""},
		{"ipv6", "[2001:db8::1]:22", nil, ""},
		{"basic auth", "target.example:443", url.UserPassword("user", "pa:ss"), basic("user", "pa:ss")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pu := *u
			pu.User = tc.user
			conn, err := dialWith(t, &pu, tc.address)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if got, want := <-heads, netHTTPConnect(t, tc.address, tc.auth); got != want {
				t.Fatalf("request:\n%q\nnet/http writes:\n%q", got, want)
			}
		})
	}
}

func TestIDNAddressIsPunycoded(t *testing.T) {
	u, heads := captureProxy(t)
	conn, err := dialWith(t, u, "bücher.example:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got, want := <-heads, netHTTPConnect(t, "xn--bcher-kva.example:443", ""); got != want {
		t.Fatalf("request:\n%q\nwant:\n%q", got, want)
	}
	if got := conn.RemoteAddr().String(); got != "bücher.example:443" {
		t.Fatalf("RemoteAddr() = %q, want the address as dialled", got)
	}
}

func TestInvalidAddressRejected(t *testing.T) {
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: "127.0.0.1:1"}, refusingDialer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{
		"target.example:443\r\nX-Injected: 1",
		"target.example:443 HTTP/1.0",
		"target.example/path:443",
		"bad\x00host:1",
	} {
		_, err := d.DialContext(context.Background(), "tcp", address)
		if err == nil || !strings.Contains(err.Error(), "invalid address") {
			t.Errorf("%q: err = %v, want an invalid address error", address, err)
		}
	}
}

// injectingAuth returns header values containing a newline.
type injectingAuth struct{ initial bool }

func (injectingAuth) Type() string { return "Basic" }
func (a injectingAuth) InitialResponse() string {
	if a.initial {
		return "x\r\nX-Injected: 1"
	}
	return ""
}
func (injectingAuth) ChallengeResponse(string) string { return "x\r\nX-Injected: 1" }

func TestInvalidAuthHeaderRejected(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("a", "b")})
	for _, initial := range []bool{true, false} {
		d, err := connect_proxy_scheme.New(u, proxy.Direct, connect_proxy_scheme.WithProxyAuth(injectingAuth{initial: initial}))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err = d.DialContext(ctx, "tcp", "target.example:22")
		cancel()
		if err == nil || !strings.Contains(err.Error(), "invalid Proxy-Authorization") {
			t.Errorf("initial=%v: err = %v, want an invalid header error", initial, err)
		}
	}
}

// TestPooledReadersDoNotLeak dials repeatedly, alternating tunnels whose
// first bytes arrive with the handshake and tunnels with none, to check a
// reused reader never carries one tunnel's bytes into another.
func TestPooledReadersDoNotLeak(t *testing.T) {
	withGreeting := startFakeProxy(t, &fakeProxy{greeting: "first-bytes"})
	without := startFakeProxy(t, &fakeProxy{})
	for i := 0; i < 50; i++ {
		c1, err := dialWith(t, withGreeting, "target.example:22")
		if err != nil {
			t.Fatal(err)
		}
		expectGreeting(t, c1, "first-bytes")
		c1.Close()

		c2, err := dialWith(t, without, "target.example:22")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c2, "mine"); err != nil {
			t.Fatal(err)
		}
		expectGreeting(t, c2, "mine")
		c2.Close()
	}
}
