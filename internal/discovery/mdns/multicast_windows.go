//go:build windows

package mdns

import (
	"net"
	"net/netip"
	"syscall"
)

func configureMulticastSocket(conn *net.UDPConn, ip netip.Addr) {
	if conn == nil || !ip.Is4() {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	b := ip.As4()
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInet4Addr(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, b)
		_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
	})
}
