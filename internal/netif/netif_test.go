//go:build windows

// File: internal/netif/netif_test.go
// Purpose: Unit tests for physical NIC discovery, IP Helper struct layout sizes, and
// interface socket pinning helpers.

package netif

import (
	"context"
	"net/netip"
	"testing"
	"unsafe"
)

func TestBestInterfaceForAddr(t *testing.T) {
	iface, err := BestInterfaceForAddr(netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		t.Fatalf("BestInterfaceForAddr(1.1.1.1) failed: %v", err)
	}
	if iface.Index == 0 {
		t.Fatalf("expected non-zero interface index")
	}
	if iface.LUID == 0 {
		t.Fatalf("expected non-zero interface LUID")
	}
	if iface.Name == "" {
		t.Fatalf("expected non-empty interface name")
	}
	t.Logf("Best interface for 1.1.1.1: idx=%d luid=%#x name=%q mac=%s addrs=%v",
		iface.Index, iface.LUID, iface.Name, iface.HardwareAddr, iface.Addrs)
}

func TestResolveEndpoint(t *testing.T) {
	ctx := context.Background()

	ep4, err := ResolveEndpoint(ctx, "203.0.113.5:51820", true)
	if err != nil {
		t.Fatalf("ResolveEndpoint IPv4 failed: %v", err)
	}
	if ep4 != netip.MustParseAddrPort("203.0.113.5:51820") {
		t.Fatalf("unexpected IPv4 endpoint: %v", ep4)
	}

	ep6, err := ResolveEndpoint(ctx, "[2001:db8::1]:51820", false)
	if err != nil {
		t.Fatalf("ResolveEndpoint IPv6 failed: %v", err)
	}
	if ep6 != netip.MustParseAddrPort("[2001:db8::1]:51820") {
		t.Fatalf("unexpected IPv6 endpoint: %v", ep6)
	}

	if _, err := ResolveEndpoint(ctx, "invalid-no-port", true); err == nil {
		t.Fatalf("expected error for endpoint without port")
	}
	if _, err := ResolveEndpoint(ctx, "127.0.0.1:0", true); err == nil {
		t.Fatalf("expected error for port 0")
	}
}

func TestIPCfgStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(RawSockaddrInet{}); got != 28 {
		t.Fatalf("RawSockaddrInet size = %d, want 28", got)
	}
	if got := unsafe.Sizeof(IPAddressPrefix{}); got != 32 {
		t.Fatalf("IPAddressPrefix size = %d, want 32", got)
	}
	if got := unsafe.Sizeof(MibUnicastIPAddressRow{}); got != 80 {
		t.Fatalf("MibUnicastIPAddressRow size = %d, want 80", got)
	}
	if got := unsafe.Sizeof(MibIPForwardRow2{}); got != 104 {
		t.Fatalf("MibIPForwardRow2 size = %d, want 104", got)
	}
	if got := unsafe.Sizeof(MibIPInterfaceRow{}); got != 168 {
		t.Fatalf("MibIPInterfaceRow size = %d, want 168", got)
	}
}
