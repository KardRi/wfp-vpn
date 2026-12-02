//go:build windows

// File: internal/datapath/nic_wintun_test.go
// Purpose: Unit tests for DirectBypassStack lifecycle and Wintun adapter creation/cleanup.

package datapath

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wintun"

	"github.com/local/wfp-vpn/internal/netif"
	"github.com/local/wfp-vpn/internal/wfp"
)

func TestDirectBypassStackLifecycle(t *testing.T) {
	stack, err := NewDirectBypassStack(1420, 0, 0, nil)
	if err != nil {
		t.Fatalf("NewDirectBypassStack: %v", err)
	}
	// Inject a harmless minimal packet (too short / dummy) and ensure no panic.
	stack.InjectOutbound([]byte{0x45, 0x00, 0x00, 0x14})
	if err := stack.Close(); err != nil {
		t.Fatalf("DirectBypassStack.Close: %v", err)
	}
}

func TestWintunAdapterCreateAndClose(t *testing.T) {
	if !wfp.IsAdmin() {
		t.Skip("requires Administrator privileges")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dllBesideTest := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err := os.Stat(dllBesideTest); err != nil {
		t.Skipf("wintun.dll not beside %s (loaded from app dir in production bin\\)", filepath.Dir(exe))
	}

	adapter, err := wintun.CreateAdapter("WfpVPNTest", "WireGuard", nil)
	if err != nil {
		t.Fatalf("wintun.CreateAdapter: %v", err)
	}
	defer adapter.Close()

	luid := adapter.LUID()
	if luid == 0 {
		t.Fatalf("expected non-zero Wintun LUID")
	}
	if err := netif.AddInterfaceAddress(luid, netip.MustParsePrefix("10.254.254.2/30")); err != nil {
		t.Fatalf("AddInterfaceAddress: %v", err)
	}
	if err := netif.SetInterfaceMTUAndMetric(luid, false, 1420, 5); err != nil {
		t.Fatalf("SetInterfaceMTUAndMetric: %v", err)
	}
	row, err := netif.AddRoute(luid, netip.MustParsePrefix("10.254.254.0/30"), netip.Addr{}, 5)
	if err != nil {
		t.Fatalf("AddRoute: %v", err)
	}
	if err := netif.DeleteRoute(row); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
}
