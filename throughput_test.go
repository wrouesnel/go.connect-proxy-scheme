package connect_proxy_scheme_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	connect_proxy_scheme "github.com/wrouesnel/go.connect-proxy-scheme"
	"golang.org/x/net/proxy"
)

const streamSize = 64 << 20 // bytes per benchmark iteration

var chunk = make([]byte, 256<<10)

// streamServer serves one stream per connection. In proxy mode it first
// answers a CONNECT request. If download, it sends streamSize bytes and closes;
// otherwise it reads until EOF and then closes.
func streamServer(b *testing.B, proxyMode, download bool) string {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var r io.Reader = conn
				if proxyMode {
					br := bufio.NewReader(conn)
					if _, err := http.ReadRequest(br); err != nil {
						return
					}
					if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
						return
					}
					r = br
				}
				if download {
					for sent := 0; sent < streamSize; sent += len(chunk) {
						if _, err := conn.Write(chunk); err != nil {
							return
						}
					}
					return
				}
				_, _ = io.Copy(io.Discard, r)
			}()
		}
	}()
	return ln.Addr().String()
}

// sink is a loopback TCP connection whose far end discards everything: a
// realistic io.Copy destination for a port forwarder.
func sink(b *testing.B) (net.Conn, func()) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
		c.Close()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	return conn, func() { conn.Close(); <-done }
}

// source is a loopback TCP connection whose far end sends streamSize bytes.
func source(b *testing.B) net.Conn {
	b.Helper()
	conn, err := net.Dial("tcp", streamServer(b, false, true))
	if err != nil {
		b.Fatal(err)
	}
	return conn
}

func dialStream(b *testing.B, tunnel bool, addr string) net.Conn {
	b.Helper()
	if !tunnel {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		return conn
	}
	d, err := connect_proxy_scheme.New(&url.URL{Scheme: "http", Host: addr}, proxy.Direct)
	if err != nil {
		b.Fatal(err)
	}
	conn, err := d.Dial("tcp", "target.example:9")
	if err != nil {
		b.Fatal(err)
	}
	return conn
}

// BenchmarkThroughput compares a tunnel against a plain TCP connection to
// the same kind of server, so the difference is the tunnel's overhead.
func BenchmarkThroughput(b *testing.B) {
	for _, mode := range []struct {
		name   string
		tunnel bool
	}{{"tcp", false}, {"tunnel", true}} {
		b.Run("download-to-discard/"+mode.name, func(b *testing.B) {
			addr := streamServer(b, mode.tunnel, true)
			b.SetBytes(streamSize)
			for b.Loop() {
				conn := dialStream(b, mode.tunnel, addr)
				if _, err := io.Copy(io.Discard, conn); err != nil {
					b.Fatal(err)
				}
				conn.Close()
			}
		})
		b.Run("download-to-tcp/"+mode.name, func(b *testing.B) {
			addr := streamServer(b, mode.tunnel, true)
			b.SetBytes(streamSize)
			for b.Loop() {
				conn := dialStream(b, mode.tunnel, addr)
				dst, wait := sink(b)
				if _, err := io.Copy(dst, conn); err != nil {
					b.Fatal(err)
				}
				conn.Close()
				wait()
			}
		})
		b.Run("upload-from-tcp/"+mode.name, func(b *testing.B) {
			addr := streamServer(b, mode.tunnel, false)
			b.SetBytes(streamSize)
			for b.Loop() {
				conn := dialStream(b, mode.tunnel, addr)
				src := source(b)
				if _, err := io.Copy(conn, src); err != nil {
					b.Fatal(err)
				}
				src.Close()
				conn.Close()
			}
		})
	}
}
