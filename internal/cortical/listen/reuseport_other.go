//go:build !linux

package listen

import (
	"context"
	"net"
	"net/netip"
)

const ReusePortSupported = false

func listenUDPReusePort(_ context.Context, addr netip.AddrPort) (*net.UDPConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
}
