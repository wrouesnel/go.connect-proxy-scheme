package connect_proxy_scheme_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

// fakeProxy is a minimal CONNECT proxy. It does not dial anywhere: on a
// successful CONNECT it writes the response and greeting in one write (as if
// the target spoke first and the bytes arrived together), then echoes.
type fakeProxy struct {
	ln net.Listener
	// wantAuth, if set, is the required Proxy-Authorization header value.
	wantAuth string
	// challengeFirst makes the proxy answer its first request with a 407 even
	// if it carries valid credentials.
	challengeFirst bool
	challenged     atomic.Bool
	// challenges are the Proxy-Authenticate headers sent with a 407
	// (default: Basic realm="test").
	challenges []string
	// closeOnChallenge makes the proxy send "Connection: close" with a 407
	// and close the connection.
	closeOnChallenge bool
	// status is the success status line to send (default "200 OK").
	status   string
	greeting string
	// hang makes the proxy never answer.
	hang bool
	// raw, if set, is written in reply to the first request verbatim, and the
	// connection is then closed.
	raw string
	// tls, if set, makes the proxy serve TLS.
	tls *tls.Config
}

func startFakeProxy(t *testing.T, p *fakeProxy) *url.URL {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	scheme := "http"
	if p.tls != nil {
		ln = tls.NewListener(ln, p.tls)
		scheme = "https"
	}
	p.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(conn)
		}
	}()
	return &url.URL{Scheme: scheme, Host: ln.Addr().String()}
}

func (p *fakeProxy) serve(conn net.Conn) {
	defer conn.Close()
	if p.hang {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if p.raw != "" {
			_, _ = io.WriteString(conn, p.raw)
			return
		}
		if req.Method != http.MethodConnect {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if p.wantAuth != "" && (req.Header.Get("Proxy-Authorization") != p.wantAuth || (p.challengeFirst && !p.challenged.Swap(true))) {
			challenges := p.challenges
			if challenges == nil {
				challenges = []string{`Basic realm="test"`}
			}
			resp := "HTTP/1.1 407 Proxy Authentication Required\r\n"
			for _, c := range challenges {
				resp += "Proxy-Authenticate: " + c + "\r\n"
			}
			if p.closeOnChallenge {
				resp += "Connection: close\r\n"
			}
			_, _ = io.WriteString(conn, resp+"Content-Length: 6\r\n\r\ndenied")
			if p.closeOnChallenge {
				return
			}
			continue
		}
		status := p.status
		if status == "" {
			status = "200 OK"
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\n\r\n"+p.greeting)
		_, _ = io.Copy(conn, br)
		return
	}
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func dialThrough(t *testing.T, u *url.URL) (net.Conn, error) {
	t.Helper()
	d, err := connect_proxy_scheme.New(u, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.DialContext(ctx, "tcp", "target.example:22")
}

func expectGreeting(t *testing.T, conn net.Conn, want string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("reading greeting: %v", err)
	}
	if string(got) != want {
		t.Fatalf("greeting = %q, want %q", got, want)
	}
}

func TestURLCredentialsAreSent(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("alice", "s3cret"), greeting: "SSH-2.0-test\r\n"})
	u.User = url.UserPassword("alice", "s3cret")

	conn, err := dialThrough(t, u)
	if err != nil {
		t.Fatalf("dial with credentials in URL: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "SSH-2.0-test\r\n")
}

func TestMissingCredentialsFail(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("alice", "s3cret")})

	if conn, err := dialThrough(t, u); err == nil {
		conn.Close()
		t.Fatal("dial without credentials succeeded")
	}
}

func TestAuthChallengeIsAnswered(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("bob", "pw"), challengeFirst: true, greeting: "hello"})
	u.User = url.UserPassword("bob", "pw")

	conn, err := dialThrough(t, u)
	if err != nil {
		t.Fatalf("dial after 407 challenge: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "hello")
}

func TestTunnelEchoesAfterGreeting(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{greeting: "220 ready\r\n"})

	conn, err := dialThrough(t, u)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "220 ready\r\n")
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	expectGreeting(t, conn, "ping")
}

func TestAny2xxEstablishesTunnel(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{status: "204 No Content", greeting: "ok"})

	conn, err := dialThrough(t, u)
	if err != nil {
		t.Fatalf("dial with 204 response: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "ok")
}

func TestContextDeadlineBoundsHandshake(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{hang: true})
	d, err := connect_proxy_scheme.New(u, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", "target.example:22")
	if err == nil {
		conn.Close()
		t.Fatal("dial to a silent proxy succeeded")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("handshake took %v, want it bounded by the context deadline", elapsed)
	}
}

func TestAuthChallengeWithConnectionClose(t *testing.T) {
	u := startFakeProxy(t, &fakeProxy{wantAuth: basic("bob", "pw"), challengeFirst: true, closeOnChallenge: true, greeting: "redialled"})
	u.User = url.UserPassword("bob", "pw")

	conn, err := dialThrough(t, u)
	if err != nil {
		t.Fatalf("dial when the proxy closes after its 407: %v", err)
	}
	defer conn.Close()
	expectGreeting(t, conn, "redialled")
}

func TestAuthChallengeAmongSeveralSchemes(t *testing.T) {
	for _, challenges := range [][]string{
		{"Negotiate", `Basic realm="test"`},
		{"NTLM", "basic"},
	} {
		u := startFakeProxy(t, &fakeProxy{wantAuth: basic("bob", "pw"), challengeFirst: true, challenges: challenges, greeting: "ok"})
		u.User = url.UserPassword("bob", "pw")

		conn, err := dialThrough(t, u)
		if err != nil {
			t.Fatalf("challenges %q: %v", challenges, err)
		}
		expectGreeting(t, conn, "ok")
		conn.Close()
	}
}
