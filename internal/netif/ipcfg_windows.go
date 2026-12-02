//go:build windows

// File: internal/netif/ipcfg_windows.go
// Purpose: Configures Wintun adapter unicast IPs, interface MTU/metrics, and split IPv4/IPv6
// routes via exact-sized Windows IP Helper (iphlpapi.dll) MIB structures.

package netif

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procInitUnicastIPAddrEntry   = modiphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIPAddrEntry = modiphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIPAddrEntry = modiphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitIPForwardEntry       = modiphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIPForwardEntry2    = modiphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIPForwardEntry2    = modiphlpapi.NewProc("DeleteIpForwardEntry2")
	procGetIPInterfaceEntry      = modiphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIPInterfaceEntry      = modiphlpapi.NewProc("SetIpInterfaceEntry")
)

const errorObjectAlreadyExists = 5010 // ERROR_OBJECT_ALREADY_EXISTS

// RawSockaddrInet matches Windows SOCKADDR_INET (28 bytes, align 4).
type RawSockaddrInet struct {
	Data [7]uint32
}

// IPAddressPrefix matches Windows IP_ADDRESS_PREFIX (32 bytes, align 4).
type IPAddressPrefix struct {
	Prefix       RawSockaddrInet
	PrefixLength uint8
	_            [3]byte
}

// MibUnicastIPAddressRow matches Windows MIB_UNICASTIPADDRESS_ROW (80 bytes, align 8).
type MibUnicastIPAddressRow struct {
	Address            RawSockaddrInet
	_                  uint32
	InterfaceLuid      uint64
	InterfaceIndex     uint32
	PrefixOrigin       uint32
	SuffixOrigin       uint32
	ValidLifetime      uint32
	PreferredLifetime  uint32
	OnLinkPrefixLength uint8
	SkipAsSource       uint8
	_                  uint16
	DadState           uint32
	ScopeId            uint32
	CreationTimeStamp  int64
}

// MibIPForwardRow2 matches Windows MIB_IPFORWARD_ROW2 (104 bytes, align 8).
type MibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    IPAddressPrefix
	NextHop              RawSockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

// MibIPInterfaceRow matches Windows MIB_IPINTERFACE_ROW (168 bytes, align 8).
type MibIPInterfaceRow struct {
	Family                               uint16
	_                                    [6]byte
	InterfaceLuid                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   uint8
	ForwardingEnabled                    uint8
	WeakHostSend                         uint8
	WeakHostReceive                      uint8
	UseAutomaticMetric                   uint8
	UseNeighborUnreachabilityDetection   uint8
	ManagedAddressConfigurationSupported uint8
	OtherStatefulConfigurationSupported  uint8
	AdvertiseDefaultRoute                uint8
	_                                    [3]byte
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMtuDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [16]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NlMtu                                uint32
	Connected                            uint8
	SupportsWakeUpPatterns               uint8
	SupportsNeighborDiscovery            uint8
	SupportsRouterDiscovery              uint8
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 uint8
	_                                    byte
}

func encodeSockaddrInet(addr netip.Addr) RawSockaddrInet {
	var sa RawSockaddrInet
	if !addr.IsValid() {
		return sa
	}
	addr = addr.Unmap()
	b := unsafe.Slice((*byte)(unsafe.Pointer(&sa.Data[0])), 28)
	if addr.Is4() {
		binary.LittleEndian.PutUint16(b[0:2], windows.AF_INET)
		a4 := addr.As4()
		copy(b[4:8], a4[:])
	} else {
		binary.LittleEndian.PutUint16(b[0:2], windows.AF_INET6)
		a16 := addr.As16()
		copy(b[8:24], a16[:])
	}
	return sa
}

// AddInterfaceAddress assigns a unicast IPv4 or IPv6 prefix to the interface identified by luid.
func AddInterfaceAddress(luid uint64, prefix netip.Prefix) error {
	var row MibUnicastIPAddressRow
	_, _, _ = procInitUnicastIPAddrEntry.Call(uintptr(unsafe.Pointer(&row)))

	row.InterfaceLuid = luid
	row.Address = encodeSockaddrInet(prefix.Addr())
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.DadState = 4 // IpDadStatePreferred (skip slow DAD wait on virtual TUN)

	r1, _, _ := procCreateUnicastIPAddrEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 && r1 != errorObjectAlreadyExists {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s): error %d (%s)", prefix, r1, windows.Errno(r1))
	}
	return nil
}

// AddRoute installs an IPv4 or IPv6 route on the interface identified by luid.
func AddRoute(luid uint64, dst netip.Prefix, nextHop netip.Addr, metric uint32) (*MibIPForwardRow2, error) {
	var row MibIPForwardRow2
	_, _, _ = procInitIPForwardEntry.Call(uintptr(unsafe.Pointer(&row)))

	masked := dst.Masked()
	row.InterfaceLuid = luid
	row.DestinationPrefix = IPAddressPrefix{
		Prefix:       encodeSockaddrInet(masked.Addr()),
		PrefixLength: uint8(masked.Bits()),
	}
	if nextHop.IsValid() {
		row.NextHop = encodeSockaddrInet(nextHop)
	} else if masked.Addr().Is4() {
		row.NextHop = encodeSockaddrInet(netip.IPv4Unspecified())
	} else {
		row.NextHop = encodeSockaddrInet(netip.IPv6Unspecified())
	}
	row.Metric = metric

	r1, _, _ := procCreateIPForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 && r1 != errorObjectAlreadyExists {
		return nil, fmt.Errorf("CreateIpForwardEntry2(%s): error %d (%s)", masked, r1, windows.Errno(r1))
	}
	return &row, nil
}

// DeleteRoute removes a route previously added via AddRoute.
func DeleteRoute(row *MibIPForwardRow2) error {
	if row == nil {
		return nil
	}
	r1, _, _ := procDeleteIPForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	if r1 != 0 && r1 != uintptr(windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("DeleteIpForwardEntry2: error %d (%s)", r1, windows.Errno(r1))
	}
	return nil
}

// SetInterfaceMTUAndMetric configures the MTU and explicit interface metric for IPv4 or IPv6.
func SetInterfaceMTUAndMetric(luid uint64, isV6 bool, mtu uint32, metric uint32) error {
	row := MibIPInterfaceRow{
		Family:        windows.AF_INET,
		InterfaceLuid: luid,
	}
	if isV6 {
		row.Family = windows.AF_INET6
	}
	r1, _, _ := procGetIPInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("GetIpInterfaceEntry: error %d (%s)", r1, windows.Errno(r1))
	}
	row.SitePrefixLength = 0 // must be 0 when calling SetIpInterfaceEntry for IPv4
	if mtu > 0 {
		row.NlMtu = mtu
	}
	row.UseAutomaticMetric = 0
	row.Metric = metric

	r1, _, _ = procSetIPInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("SetIpInterfaceEntry: error %d (%s)", r1, windows.Errno(r1))
	}
	return nil
}
