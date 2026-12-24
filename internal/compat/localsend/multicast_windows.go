//go:build windows

package localsend

import (
	"net"
	"net/netip"
	"syscall"
)

const localSendMulticastTTL = 1

func configureMulticastSocket(conn *net.UDPConn, ip netip.Addr) {
	if conn == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	hasIPv4 := ip.IsValid() && ip.Unmap().Is4()
	var b [4]byte
	if hasIPv4 {
		b = ip.Unmap().As4()
	}
	_ = raw.Control(func(fd uintptr) {
		if hasIPv4 {
			_ = syscall.SetsockoptInet4Addr(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, b)
		}
		// Keep 224.0.0.167 strictly LAN-scoped (link-local multicast TTL=1).
		_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, localSendMulticastTTL)
		_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
	})
}
