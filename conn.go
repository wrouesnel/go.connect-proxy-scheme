package connect_proxy_scheme //nolint:revive

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
)

// tunnelConn is an established CONNECT tunnel. It returns any bytes that were
// read past the proxy's response before reading from the connection again,
// and reports the tunnel's far end as its RemoteAddr.
type tunnelConn struct {
	net.Conn
	r       *bufio.Reader // nil once drained
	address string
}

func newTunnelConn(conn net.Conn, br *bufio.Reader, address string) *tunnelConn {
	c := &tunnelConn{Conn: conn, address: address}
	if br.Buffered() > 0 {
		c.r = br
	} else {
		putReader(br)
	}
	return c
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p)
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

// WriteTo lets io.Copy from the tunnel use the connection's fast paths (such
// as splice(2) between TCP sockets on Linux), which wrapping it would
// otherwise hide. Buffered bytes from the handshake are written first.
func (c *tunnelConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if c.r != nil {
		if n := c.r.Buffered(); n > 0 {
			buf, _ := c.r.Peek(n)
			m, err := w.Write(buf)
			written += int64(m)
			_, _ = c.r.Discard(m)
			if err != nil {
				return written, err
			}
		}
		c.r = nil
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

// ReadFrom lets io.Copy into the tunnel use the connection's fast paths.
func (c *tunnelConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(c.Conn, r)
}

// RemoteAddr returns the address that was dialled through the proxy.
func (c *tunnelConn) RemoteAddr() net.Addr {
	return targetAddr(c.address)
}

// ProxyAddr returns the address of the proxy the tunnel runs through.
func (c *tunnelConn) ProxyAddr() net.Addr {
	return c.Conn.RemoteAddr()
}

// NetConn returns the underlying connection to the proxy (a *tls.Conn for an
// https:// proxy).
func (c *tunnelConn) NetConn() net.Conn {
	return c.Conn
}

// CloseWrite half-closes the tunnel, if the connection to the proxy supports it.
func (c *tunnelConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// TunnelAddr is the RemoteAddr of a tunnel dialled by hostname, which cannot
// be represented as a *net.TCPAddr without resolving it.
type TunnelAddr struct {
	Address string
}

func (a TunnelAddr) Network() string { return "tcp" }
func (a TunnelAddr) String() string  { return a.Address }

// targetAddr returns a *net.TCPAddr when address is a literal IP and port, and
// a TunnelAddr otherwise.
func targetAddr(address string) net.Addr {
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return net.TCPAddrFromAddrPort(ap)
	}
	return TunnelAddr{Address: address}
}
