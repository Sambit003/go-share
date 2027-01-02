//go:build !windows

package mdns

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

const mdnsMulticastTTL = 255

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
			_ = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, b)
		}
		// RFC 6762 §11: mDNS packets MUST be sent with IP TTL = 255 so Apple
		// mDNSResponder and RFC-compliant peers accept them.
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, mdnsMulticastTTL)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
	})
}

func configureMulticastSocketV6(conn *net.UDPConn, ifaceIndex int) {
	if conn == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		if ifaceIndex > 0 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifaceIndex)
		}
		// RFC 6762 §11: mDNS packets MUST be sent with IPv6 Hop Limit = 255.
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, mdnsMulticastTTL)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 1)
	})
}

func isLocalNetworkPermissionErr(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EHOSTUNREACH)
}
