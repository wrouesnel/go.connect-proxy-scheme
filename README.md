[![CI](https://github.com/wrouesnel/go.connect-proxy-scheme/actions/workflows/ci.yml/badge.svg)](https://github.com/wrouesnel/go.connect-proxy-scheme/actions/workflows/ci.yml)
[![Coverage Status](https://coveralls.io/repos/github/wrouesnel/go.connect-proxy-scheme/badge.svg?branch=main)](https://coveralls.io/github/wrouesnel/go.connect-proxy-scheme?branch=main)

# HTTP Connect Scheme Support for golang.org/x/net/proxy

A [golang.org/x/net/proxy](https://pkg.go.dev/golang.org/x/net/proxy) compatible
scheme registration  that establishes the TCP connection over an [HTTP CONNECT Tunnel](https://en.wikipedia.org/wiki/HTTP_tunnel#HTTP_CONNECT_tunneling).

This is a refactor of https://github.com/mwitkow/go-http-dialer to make it compatible
with `golang.org/x/net/proxy`

## Features
 - [x] unencrypted connection to proxy (e.g. `http://proxy.example.com:3128`)
 - [x] TLS connection to proxy (customizeable) (e.g. `https://proxy.example.com`)
 - [x] customizeable for `Proxy-Authenticate`, with challenge-response semantics
 - [x] out of the box support for `Basic` auth, including credentials in the proxy URL
   (`http://user:pass@proxy.example.com:3128`)
 - [x] appropriate `RemoteAddr` remapping: a tunnel's `RemoteAddr()` is the address
   dialled through the proxy, not the proxy itself

## Usage

### Simple

Call `proxy.RegisterDialerType("http", connect_proxy_scheme.ConnectProxy)`
somewhere in your application to register the handler for HTTP proxies, and
`proxy.RegisterDialerType("https", connect_proxy_scheme.ConnectProxy)` for
proxies reached over TLS. Then use `proxy.FromURL` as usual.

If no port is given, `http://` proxies default to port 8080 and `https://`
proxies to 443.

Be aware that `HTTP_PROXY` and `HTTPS_PROXY` and related environment variables
are not picked up automatically by `golang.org/x/net/proxy` because it does
not have support for them (and neither does this library). If you want to use
environment variable configuration you'll need to write it yourself.

### Worked Example

```go
package main

import (
	"fmt"
	"net/http"
	"net/url"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

func init() {
	proxy.RegisterDialerType("http", connect_proxy_scheme.ConnectProxy)
	proxy.RegisterDialerType("https", connect_proxy_scheme.ConnectProxy)
}

func main() {
	u, err := url.Parse("http://user:password@some-squid-proxy:3128")
	if err != nil {
		panic(err)
	}

	dialer, err := proxy.FromURL(u, proxy.Direct)
	if err != nil {
		panic(err)
	}

	tr := &http.Transport{
		DialContext: dialer.(proxy.ContextDialer).DialContext,
	}
	client := http.Client{Transport: tr}

	resp, err := client.Get("http://google.com")
	if err != nil {
		panic(err)
	}

	fmt.Println(resp)
}
```

### Options

Use `connect_proxy_scheme.New` directly to customize the tunnel:

```go
dialer, err := connect_proxy_scheme.New(u, proxy.Direct,
	// TLS settings for an https:// proxy. ServerName defaults to the proxy's host.
	connect_proxy_scheme.WithTLS(&tls.Config{RootCAs: pool}),
	// Any ProxyAuthorization implementation; overrides credentials in the URL.
	connect_proxy_scheme.WithProxyAuth(connect_proxy_scheme.AuthBasic("user", "password")),
)
```

### Tunnel connections

The `net.Conn` returned for a tunnel also has:

 - `ProxyAddr() net.Addr`: the address of the proxy.
 - `NetConn() net.Conn`: the underlying connection to the proxy (a `*tls.Conn`
   for an `https://` proxy).
 - `CloseWrite() error`: half-closes the tunnel, when the underlying connection
   supports it.

`RemoteAddr()` is a `*net.TCPAddr` when an IP address was dialled, and a
`connect_proxy_scheme.TunnelAddr` holding the `host:port` otherwise.

If the context passed to `DialContext` has a deadline, it bounds the whole
handshake with the proxy, and errors wrap their cause, so
`errors.Is(err, context.DeadlineExceeded)` works.
