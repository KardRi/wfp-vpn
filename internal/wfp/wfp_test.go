//go:build windows

// File: internal/wfp/wfp_test.go
// Purpose: Unit and Admin smoke tests verifying amd64 WFP struct sizes, offsets, and
// dynamic session cleanup behavior.

package wfp

import (
	"os"
	"testing"
	"unsafe"
)

func TestWFPStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(DisplayData0{}); got != 16 {
		t.Fatalf("DisplayData0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(ByteBlob{}); got != 16 {
		t.Fatalf("ByteBlob size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(Value0{}); got != 16 {
		t.Fatalf("Value0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(ConditionValue0{}); got != 16 {
		t.Fatalf("ConditionValue0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(Session0{}); got != 72 {
		t.Fatalf("Session0 size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(SubLayer0{}); got != 72 {
		t.Fatalf("SubLayer0 size = %d, want 72", got)
	}
	if got := unsafe.Sizeof(Action0{}); got != 20 {
		t.Fatalf("Action0 size = %d, want 20", got)
	}
	if got := unsafe.Sizeof(FilterCondition0{}); got != 40 {
		t.Fatalf("FilterCondition0 size = %d, want 40", got)
	}

	var f Filter0
	if got := unsafe.Sizeof(f); got != 200 {
		t.Fatalf("Filter0 size = %d, want 200", got)
	}
	if got := unsafe.Offsetof(f.Action); got != 128 {
		t.Fatalf("Filter0.Action offset = %d, want 128", got)
	}
	if got := unsafe.Offsetof(f.RawContext); got != 152 {
		t.Fatalf("Filter0.RawContext offset = %d, want 152", got)
	}
	if got := unsafe.Offsetof(f.Reserved); got != 168 {
		t.Fatalf("Filter0.Reserved offset = %d, want 168", got)
	}
	if got := unsafe.Offsetof(f.FilterId); got != 176 {
		t.Fatalf("Filter0.FilterId offset = %d, want 176", got)
	}
	if got := unsafe.Offsetof(f.EffectiveWeight); got != 184 {
		t.Fatalf("Filter0.EffectiveWeight offset = %d, want 184", got)
	}
	if fwpByteBlobType != 12 {
		t.Fatalf("fwpByteBlobType = %d, want 12", fwpByteBlobType)
	}
	if fwpMatchFlagsNoneSet != 8 {
		t.Fatalf("fwpMatchFlagsNoneSet = %d, want 8", fwpMatchFlagsNoneSet)
	}
	if fwpMatchNotEqual != 10 {
		t.Fatalf("fwpMatchNotEqual = %d, want 10", fwpMatchNotEqual)
	}
}

func TestGetAppIdFromFileName(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	blob, err := GetAppIdFromFileName(exe)
	if err != nil {
		t.Fatalf("GetAppIdFromFileName(%q) failed: %v", exe, err)
	}
	if len(blob) < 4 || len(blob)%2 != 0 {
		t.Fatalf("unexpected AppId blob length %d", len(blob))
	}
	t.Logf("Resolved AppId blob (%d bytes) for %s", len(blob), exe)
}

func TestDynamicSessionLifecycle(t *testing.T) {
	if !IsAdmin() {
		_, err := Open("wfp-vpn-test")
		if err == nil {
			t.Fatalf("expected Open without Administrator privileges to return an error")
		}
		t.Logf("Non-admin Open returned expected permission error: %v", err)
		return
	}

	mgr, err := Open("wfp-vpn-test")
	if err != nil {
		t.Fatalf("Open failed under Admin: %v", err)
	}
	defer mgr.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	permitIDs, err := mgr.PermitApp(exe, 15)
	if err != nil {
		t.Fatalf("PermitApp: %v", err)
	}
	if len(permitIDs) != 2 {
		t.Fatalf("expected 2 permit filter IDs, got %d", len(permitIDs))
	}

	blockIDs, err := mgr.BlockApp(BlockAppOptions{
		ExePath:       exe,
		BlockV4:       true,
		BlockV6:       true,
		AllowLoopback: true,
		Weight:        5,
	})
	if err != nil {
		t.Fatalf("BlockApp: %v", err)
	}
	if len(blockIDs) != 2 {
		t.Fatalf("expected 2 block filter IDs, got %d", len(blockIDs))
	}
	for _, id := range blockIDs {
		if err := mgr.DeleteFilter(id); err != nil {
			t.Fatalf("DeleteFilter(%d): %v", id, err)
		}
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
