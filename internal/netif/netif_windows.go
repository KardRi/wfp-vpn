//go:build windows

// File: internal/netif/netif_windows.go
// Purpose: Discovers active physical Windows network interfaces via IP Helper APIs and
// pins WireGuard outer UDP sockets to physical interface indices to prevent routing loops.

package netif

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
)

var (
	modiphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestIfEx      = modiphlpapi.NewProc("GetBestInterfaceEx")
	procConvertIfIdxLuid = modiphlpapi.NewProc("ConvertInterfaceIndexToLuid")
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF in ws2ipdef.h
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF in ws2ipdef.h
)

// PhysicalInterface describes an active Windows network interface used for physical egress.
type PhysicalInterface struct {
	Index        uint32
	LUID         uint64
	Name         string
	HardwareAddr string
	Addrs        []netip.Prefix
}

// InterfaceIndexToLUID converts a Windows interface index into its 64-bit NET_LUID.
func InterfaceIndexToLUID(ifIndex uint32) (uint64, error) {
	var luid uint64
	r1, _, callErr := procConvertIfIdxLuid.Call(uintptr(ifIndex), uintptr(unsafe.Pointer(&luid)))
	if r1 != 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, fmt.Errorf("ConvertInterfaceIndexToLuid(%d): error %d (%w)", ifIndex, r1, callErr)
		}
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid(%d): error %d", ifIndex, r1)
	}
	return luid, nil
}

type sockaddrIn struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

type sockaddrIn6 struct {
	Family   uint16
	Port     uint16
	Flowinfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

// BestInterfaceForAddr queries Windows GetBestInterfaceEx to locate the physical egress interface for dst.
func BestInterfaceForAddr(dst netip.Addr) (*PhysicalInterface, error) {
	dst = dst.Unmap()
	if !dst.IsValid() {
		return nil, errors.New("invalid destination IP address")
	}

	var ptr uintptr
	if dst.Is4() {
		sa := sockaddrIn{
			Family: windows.AF_INET,
			Addr:   dst.As4(),
		}
		ptr = uintptr(unsafe.Pointer(&sa))
	} else {
		sa := sockaddrIn6{
			Family: windows.AF_INET6,
			Addr:   dst.As16(),
		}
		ptr = uintptr(unsafe.Pointer(&sa))
	}

	var bestIdx uint32
	r1, _, callErr := procGetBestIfEx.Call(ptr, uintptr(unsafe.Pointer(&bestIdx)))
	if r1 != 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return nil, fmt.Errorf("GetBestInterfaceEx(%s): error %d (%w)", dst, r1, callErr)
		}
		return nil, fmt.Errorf("GetBestInterfaceEx(%s): error %d", dst, r1)
	}
	if bestIdx == 0 {
		return nil, fmt.Errorf("GetBestInterfaceEx(%s): returned interface index 0", dst)
	}

	iface, err := net.InterfaceByIndex(int(bestIdx))
	if err != nil {
		return nil, fmt.Errorf("InterfaceByIndex(%d): %w", bestIdx, err)
	}

	rawAddrs, err := iface.Addrs()
	var prefixes []netip.Prefix
	if err == nil {
		for _, a := range rawAddrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					ones, _ := ipNet.Mask.Size()
					prefixes = append(prefixes, netip.PrefixFrom(addr.Unmap(), ones))
				}
			}
		}
	}

	luid, _ := InterfaceIndexToLUID(bestIdx)

	return &PhysicalInterface{
		Index:        bestIdx,
		LUID:         luid,
		Name:         iface.Name,
		HardwareAddr: iface.HardwareAddr.String(),
		Addrs:        prefixes,
	}, nil
}

// ResolveEndpoint resolves a host:port, ipv4:port, or [ipv6]:port endpoint string to an AddrPort.
func ResolveEndpoint(ctx context.Context, raw string, preferV4 bool) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint %q: %w", raw, err)
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port64 == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint port %q", portStr)
	}
	port := uint16(port64)

	if addr, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), port), nil
	}

	network := "ip"
	if preferV4 {
		network = "ip4"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if (err != nil || len(addrs) == 0) && preferV4 {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve endpoint %q: no addresses returned", host)
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), port), nil
}

// PinSocketToInterface sets IP_UNICAST_IF or IPV6_UNICAST_IF on a Windows socket handle.
func PinSocketToInterface(fd windows.Handle, family uint16, ifIndex uint32) error {
	switch family {
	case windows.AF_INET:
		var bytes [4]byte
		binary.BigEndian.PutUint32(bytes[:], ifIndex)
		netOrderIdx := *(*uint32)(unsafe.Pointer(&bytes[0]))
		return windows.SetsockoptInt(fd, windows.IPPROTO_IP, ipUnicastIf, int(netOrderIdx))
	case windows.AF_INET6:
		return windows.SetsockoptInt(fd, windows.IPPROTO_IPV6, ipv6UnicastIf, int(ifIndex))
	default:
		return fmt.Errorf("unsupported address family %d", family)
	}
}

// ApplyWireGuardBindInterface pins the WireGuard Bind sockets to physical interface indices.
// Note: bind.Open (via dev.Up) must already have been called before calling this.
func ApplyWireGuardBindInterface(bind conn.Bind, ifIndex4 uint32, ifIndex6 uint32, blockV6 bool) error {
	bsi, ok := bind.(conn.BindSocketToInterface)
	if !ok {
		return errors.New("wireguard bind does not implement BindSocketToInterface")
	}
	if ifIndex4 > 0 {
		if err := bsi.BindSocketToInterface4(ifIndex4, false); err != nil {
			return fmt.Errorf("BindSocketToInterface4(%d): %w", ifIndex4, err)
		}
	}
	if blockV6 {
		// Blackhole IPv6 outer sends if IPv6 is disabled; ignore error if no v6 socket exists.
		_ = bsi.BindSocketToInterface6(0, true)
	} else if ifIndex6 > 0 {
		if err := bsi.BindSocketToInterface6(ifIndex6, false); err != nil {
			return fmt.Errorf("BindSocketToInterface6(%d): %w", ifIndex6, err)
		}
	}
	return nil
}
