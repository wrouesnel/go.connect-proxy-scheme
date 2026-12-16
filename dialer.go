// Copyright 2016 Michal Witkowski. All Rights Reserved.
// See LICENSE for licensing terms.

// Package connect_proxy_scheme provides HTTP(S) CONNECT tunneling net.Dialer. It allows you to
// establish arbitrary TCP connections (as long as your proxy allows them) through a HTTP(S) CONNECT point.
package connect_proxy_scheme //nolint:revive

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/proxy"
)

// Option configures an HttpConnectTunnel created by New.
type Option func(*HttpConnectTunnel)

// WithTLS sets the TLS configuration used to connect to an https:// proxy. It
// is ignored for other proxy schemes.
// If config.ServerName is empty, the proxy's hostname is used. The config is
// cloned, so it may be reused by the caller.
func WithTLS(config *tls.Config) Option {
	return func(t *HttpConnectTunnel) {
		if config != nil {
			t.tlsConfig = config.Clone()
		}
	}
}

// WithProxyAuth sets the proxy authorization, overriding any credentials in
// the proxy URL.
func WithProxyAuth(auth ProxyAuthorization) Option {
	return func(t *HttpConnectTunnel) {
		t.auth = auth
	}
}

// New constructs an HttpConnectTunnel to be used a net.Dial command.
// The first parameter is a proxy URL, for example https://foo.example.com:9090 will use foo.example.com as proxy on
// port 9090 using TLS for connectivity. Credentials in the URL (http://user:pass@proxy:3128) are sent with Basic
// proxy authorization.
func New(proxyUrl *url.URL, dialer proxy.Dialer, opts ...Option) (*HttpConnectTunnel, error) {
	t := &HttpConnectTunnel{
		parentDialer: dialer,
		proxyScheme:  proxyUrl.Scheme,
		proxyHost:    proxyUrl.Hostname(),
		proxyPort:    proxyUrl.Port(),
		proxyPath:    proxyUrl.Path,
	}

	if t.proxyPort == "" {
		if t.proxyScheme == "https" {
			t.proxyPort = "443"
		} else {
			t.proxyPort = "8080"
		}
	}
	t.proxyAddr = net.JoinHostPort(t.proxyHost, t.proxyPort)

	if proxyUrl.User != nil {
		username := proxyUrl.User.Username()
		password, _ := proxyUrl.User.Password()
		t.auth = AuthBasic(username, password)
	}

	for _, opt := range opts {
		opt(t)
	}

	if t.proxyScheme != "https" {
		// WithTLS only applies to https:// proxies.
		t.tlsConfig = nil
	} else {
		if t.tlsConfig == nil {
			t.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if t.tlsConfig.ServerName == "" {
			t.tlsConfig.ServerName = t.proxyHost
		}
	}

	return t, nil
}

// ConnectProxy has the signature proxy.RegisterDialerType expects. Register it
// for "http" and/or "https" proxy URLs.
func ConnectProxy(proxyUrl *url.URL, dialer proxy.Dialer) (proxy.Dialer, error) {
	return New(proxyUrl, dialer)
}

var _ = proxy.Dialer(HttpConnectTunnel{})
var _ = proxy.ContextDialer(HttpConnectTunnel{})

// HttpConnectTunnel represents a configured HTTP Connect Tunnel dialer.
type HttpConnectTunnel struct {
	parentDialer proxy.Dialer
	proxyScheme  string
	proxyHost    string
	proxyPort    string
	proxyPath    string
	proxyAddr    string
	auth         ProxyAuthorization
	tlsConfig    *tls.Config
}

func (t HttpConnectTunnel) dialProxy(ctx context.Context) (net.Conn, error) {
	var (
		conn net.Conn
		err  error
	)
	if f, ok := t.parentDialer.(proxy.ContextDialer); ok {
		conn, err = f.DialContext(ctx, "tcp", t.proxyAddr)
	} else {
		conn, err = dialContext(ctx, t.parentDialer, "tcp", t.proxyAddr)
	}
	if err != nil || t.tlsConfig == nil {
		return conn, err
	}

	tlsConn := tls.Client(conn, t.tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TLS handshake with proxy: %w", err)
	}
	return tlsConn, nil
}

// DialContext connects to address through the proxy. The returned
// connection's RemoteAddr reports address (the tunnel's far end), not the
// proxy.
func (t HttpConnectTunnel) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("network type '%v' unsupported (only 'tcp')", network)
	}

	target, err := httpguts.PunycodeHostPort(address)
	if err != nil || strings.ContainsAny(target, " /") || !httpguts.ValidHostHeader(target) {
		return nil, fmt.Errorf("http_tunnel: invalid address %q", address)
	}

	authHdr := ""
	if t.auth != nil {
		if ir := t.auth.InitialResponse(); ir != "" {
			authHdr = t.auth.Type() + " " + ir
		}
	}
	req, err := connectRequest(target, authHdr)
	if err != nil {
		return nil, err
	}

	conn, br, resp, err := t.dialAndRoundtrip(ctx, req)
	if err != nil {
		return nil, err
	}

	// Retry request with auth, if available.
	if resp.StatusCode == http.StatusProxyAuthRequired && t.auth != nil {
		responseHdr, err := t.performAuthChallengeResponse(resp)
		if err == nil {
			req, err = connectRequest(target, t.auth.Type()+" "+responseHdr)
		}
		if err != nil {
			closeHandshake(conn, br)
			return nil, err
		}
		if resp.Close {
			// The proxy is closing this connection: answer on a new one.
			closeHandshake(conn, br)
			conn, br, resp, err = t.dialAndRoundtrip(ctx, req)
			if err != nil {
				return nil, err
			}
		} else {
			// Drain the challenge's body so the retry's response is read cleanly.
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			resp, err = doRoundtrip(conn, br, req)
			if err != nil {
				closeHandshake(conn, br)
				return nil, err
			}
		}
	}

	// Any 2xx response to CONNECT means the tunnel is established (RFC 9110 9.3.6).
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		closeHandshake(conn, br)
		return nil, fmt.Errorf("http_tunnel: failed proxying: %s", resp.Status)
	}

	// Clear the handshake deadline so the tunnel itself is not affected.
	if _, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(time.Time{})
	}
	// Anything br buffered past the response belongs to the tunnelled stream
	// and must not be dropped.
	return newTunnelConn(conn, br, address), nil
}

// connectRequest returns the CONNECT request for target, which must already
// be validated. It is the same request net/http would write, without
// building an http.Request and a 4 KiB bufio.Writer for every dial.
func connectRequest(target, authHdr string) ([]byte, error) {
	if authHdr != "" && !httpguts.ValidHeaderFieldValue(authHdr) {
		return nil, errors.New("http_tunnel: invalid " + hdrProxyAuthResp + " header value")
	}
	n := len("CONNECT  HTTP/1.1\r\nHost: \r\nUser-Agent: Go-http-client/1.1\r\n\r\n") + 2*len(target)
	if authHdr != "" {
		n += len(hdrProxyAuthResp) + len(": \r\n") + len(authHdr)
	}
	b := make([]byte, 0, n)
	b = append(b, "CONNECT "...)
	b = append(b, target...)
	b = append(b, " HTTP/1.1\r\nHost: "...)
	b = append(b, target...)
	b = append(b, "\r\nUser-Agent: Go-http-client/1.1\r\n"...)
	if authHdr != "" {
		b = append(b, hdrProxyAuthResp+": "...)
		b = append(b, authHdr...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "\r\n"...)
	return b, nil
}

// dialAndRoundtrip dials the proxy and sends req on a new connection. The
// connection's deadline is set from ctx, bounding the CONNECT handshake. On
// error the connection is closed.
func (t HttpConnectTunnel) dialAndRoundtrip(ctx context.Context, req []byte) (net.Conn, *bufio.Reader, *http.Response, error) {
	conn, err := t.dialProxy(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("http_tunnel: failed dialing to proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	br := getReader(conn)
	resp, err := doRoundtrip(conn, br, req)
	if err != nil {
		closeHandshake(conn, br)
		return nil, nil, nil, err
	}
	return conn, br, resp, nil
}

// Dial is an implementation of net.Dialer, and returns a TCP connection handle to the host that HTTP CONNECT reached.
func (t HttpConnectTunnel) Dial(network string, address string) (net.Conn, error) {
	return t.DialContext(context.Background(), network, address)
}

// connectReq tells http.ReadResponse that the response answers a CONNECT, so
// a 2xx has no body. ReadResponse only reads it.
var connectReq = &http.Request{Method: http.MethodConnect}

func doRoundtrip(conn net.Conn, br *bufio.Reader, req []byte) (*http.Response, error) {
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("http_tunnel: failed writing request: %w", err)
	}
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		return nil, fmt.Errorf("http_tunnel: failed reading response: %w", err)
	}
	return resp, nil
}

// readerPool holds the handshake's response readers. Most tunnels have
// nothing buffered once the handshake is done, so their reader is reused.
var readerPool sync.Pool

func getReader(conn net.Conn) *bufio.Reader {
	if br, ok := readerPool.Get().(*bufio.Reader); ok {
		br.Reset(conn)
		return br
	}
	return bufio.NewReader(conn)
}

func putReader(br *bufio.Reader) {
	br.Reset(nil)
	readerPool.Put(br)
}

// closeHandshake abandons a failed handshake.
func closeHandshake(conn net.Conn, br *bufio.Reader) {
	conn.Close()
	putReader(br)
}

// performAuthChallengeResponse answers the proxy's challenge for our
// authorization scheme. A proxy may offer several schemes, in one
// Proxy-Authenticate header each; scheme names are case-insensitive.
func (t HttpConnectTunnel) performAuthChallengeResponse(resp *http.Response) (string, error) {
	offered := resp.Header.Values(hdrProxyAuthReq)
	for _, hdr := range offered {
		scheme, challenge, _ := strings.Cut(strings.TrimSpace(hdr), " ")
		if strings.EqualFold(scheme, t.auth.Type()) {
			return t.auth.ChallengeResponse(strings.TrimSpace(challenge)), nil
		}
	}
	return "", fmt.Errorf("http_tunnel: expected '%v' Proxy authentication, got: '%v'", t.auth.Type(), strings.Join(offered, ", "))
}

// WARNING: this can leak a goroutine for as long as the underlying Dialer implementation takes to timeout
// A Conn returned from a successful Dial after the context has been cancelled will be immediately closed.
func dialContext(ctx context.Context, d proxy.Dialer, network, address string) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := d.Dial(network, address)
		done <- result{conn, err}
	}()
	select {
	case <-ctx.Done():
		// The dial may still succeed: close the connection when it does.
		go func() {
			if r := <-done; r.conn != nil {
				r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-done:
		return r.conn, r.err
	}
}
