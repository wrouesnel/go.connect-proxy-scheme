package connect_proxy_scheme //nolint:revive

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
)

// tunnelConn is an established CONNECT tunnel. It returns any bytes that were
// read past the proxy's response before reading from the connection again,
// and reports the tunnel's far end as its RemoteAddr.
type tunnelConn struct {
	net.Conn
	r      *bufio.Reader // nil once drained
	remote net.Addr
}

func newTunnelConn(conn net.Conn, br *bufio.Reader, address string) *tunnelConn {
	c := &tunnelConn{Conn: conn, remote: targetAddr(address)}
	if br.Buffered() > 0 {
		c.r = br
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

// RemoteAddr returns the address that was dialled through the proxy.
func (c *tunnelConn) RemoteAddr() net.Addr {
	return c.remote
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
