//go:build windows

// File: internal/classifier/proc_windows.go
// Purpose: Queries Windows process executable paths (PROCESS_QUERY_LIMITED_INFORMATION)
// and parent-PID process snapshots for application matching.

package classifier

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessInfo describes a Windows process identified by PID.
type ProcessInfo struct {
	PID       uint32
	ParentPID uint32
	ExePath   string
	BaseName  string
}

// QueryProcessExePath returns the Win32 full executable path for pid using
// PROCESS_QUERY_LIMITED_INFORMATION so protected/elevated processes can be inspected.
func QueryProcessExePath(pid uint32) (string, error) {
	if pid == 0 {
		return "System Idle Process", nil
	}
	if pid == 4 {
		return "System", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			buf = make([]uint16, 32768)
			n = uint32(len(buf))
			err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		}
		if err != nil {
			return "", fmt.Errorf("QueryFullProcessImageName(%d): %w", pid, err)
		}
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// SnapshotParentPIDs captures a point-in-time map of PID -> ParentPID across running processes.
func SnapshotParentPIDs() (map[uint32]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	parents := make(map[uint32]uint32, 256)
	for {
		parents[pe.ProcessID] = pe.ParentProcessID
		if err := windows.Process32Next(snap, &pe); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return parents, fmt.Errorf("Process32Next: %w", err)
		}
	}
	return parents, nil
}

func normalizeExePath(p string) string {
	return strings.ToLower(filepath.Clean(strings.TrimSpace(p)))
}

func exeBaseName(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(p))
}
