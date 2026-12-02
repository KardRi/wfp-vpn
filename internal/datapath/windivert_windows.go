//go:build windows

// File: internal/datapath/windivert_windows.go
// Purpose: Pure-Go dynamic WinDivert.dll bindings, WINDIVERT_ADDRESS helpers, and
// SOCKET-layer 128-bit address decoding.

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winDivertLayerNetwork        = 0
	winDivertLayerNetworkForward = 1
	winDivertLayerFlow           = 2
	winDivertLayerSocket         = 3
	winDivertLayerReflect        = 4

	winDivertEventNetworkPacket   = 0
	winDivertEventFlowEstablished = 1
	winDivertEventFlowDeleted     = 2
	winDivertEventSocketBind      = 3
	winDivertEventSocketConnect   = 4
	winDivertEventSocketListen    = 5
	winDivertEventSocketAccept    = 6
	winDivertEventSocketClose     = 7

	winDivertFlagSniff    = 0x0001
	winDivertFlagDrop     = 0x0002
	winDivertFlagRecvOnly = 0x0004
	winDivertFlagSendOnly = 0x0008

	winDivertShutdownRecv = 0x1
	winDivertShutdownSend = 0x2
	winDivertShutdownBoth = 0x3
)

// WinDivertAddress matches WINDIVERT_ADDRESS (80 bytes on amd64).
type WinDivertAddress struct {
	Timestamp int64
	Bitfield  uint32
	Reserved2 uint32
	Data      [64]byte
}

func (a *WinDivertAddress) Layer() uint8 { return uint8(a.Bitfield & 0xff) }
func (a *WinDivertAddress) Event() uint8 { return uint8((a.Bitfield >> 8) & 0xff) }
func (a *WinDivertAddress) Outbound() bool {
	return (a.Bitfield & (1 << 17)) != 0
}
func (a *WinDivertAddress) Impostor() bool {
	return (a.Bitfield & (1 << 19)) != 0
}
func (a *WinDivertAddress) SetOutbound(v bool) {
	if v {
		a.Bitfield |= 1 << 17
	} else {
		a.Bitfield &^= 1 << 17
	}
}
func (a *WinDivertAddress) IPv6() bool {
	return (a.Bitfield & (1 << 20)) != 0
}
func (a *WinDivertAddress) SetIPv6(v bool) {
	if v {
		a.Bitfield |= 1 << 20
	} else {
		a.Bitfield &^= 1 << 20
	}
}
func (a *WinDivertAddress) SetLayer(layer uint8) {
	a.Bitfield = (a.Bitfield &^ 0xff) | uint32(layer)
}
func (a *WinDivertAddress) SetEvent(ev uint8) {
	a.Bitfield = (a.Bitfield &^ (0xff << 8)) | (uint32(ev) << 8)
}

func (a *WinDivertAddress) NetworkIfIdx() (ifIdx, subIfIdx uint32) {
	return binary.LittleEndian.Uint32(a.Data[0:4]), binary.LittleEndian.Uint32(a.Data[4:8])
}

func (a *WinDivertAddress) SetNetworkIfIdx(ifIdx, subIfIdx uint32) {
	binary.LittleEndian.PutUint32(a.Data[0:4], ifIdx)
	binary.LittleEndian.PutUint32(a.Data[4:8], subIfIdx)
}

// WinDivertSocketEvent extracts WINDIVERT_DATA_SOCKET fields from Data[0..63].
type WinDivertSocketEvent struct {
	EndpointID uint64
	ProcessID  uint32
	LocalAddr  netip.Addr
	RemoteAddr netip.Addr
	LocalPort  uint16
	RemotePort uint16
	Protocol   uint8
}

func (a *WinDivertAddress) SocketData() WinDivertSocketEvent {
	var local16, remote16 [16]byte
	// WinDivert stores LocalAddr/RemoteAddr as 4 host-order uint32s with index 0
	// as the lowest 32 bits and index 3 as the highest 32 bits.
	for i := 0; i < 4; i++ {
		lw := binary.LittleEndian.Uint32(a.Data[20+i*4 : 24+i*4])
		rw := binary.LittleEndian.Uint32(a.Data[36+i*4 : 40+i*4])
		off := (3 - i) * 4
		binary.BigEndian.PutUint32(local16[off:off+4], lw)
		binary.BigEndian.PutUint32(remote16[off:off+4], rw)
	}
	return WinDivertSocketEvent{
		EndpointID: binary.LittleEndian.Uint64(a.Data[0:8]),
		ProcessID:  binary.LittleEndian.Uint32(a.Data[16:20]),
		LocalAddr:  netip.AddrFrom16(local16).Unmap(),
		RemoteAddr: netip.AddrFrom16(remote16).Unmap(),
		LocalPort:  binary.LittleEndian.Uint16(a.Data[52:54]),
		RemotePort: binary.LittleEndian.Uint16(a.Data[54:56]),
		Protocol:   a.Data[56],
	}
}

var (
	wdLoadOnce sync.Once
	wdLoadErr  error

	modWinDivert            *windows.LazyDLL
	procWinDivertOpen       *windows.LazyProc
	procWinDivertRecv       *windows.LazyProc
	procWinDivertSend       *windows.LazyProc
	procWinDivertShutdown   *windows.LazyProc
	procWinDivertClose      *windows.LazyProc
	procWinDivertCalcCsum   *windows.LazyProc
	procWinDivertParseIPv6  *windows.LazyProc
)

// FindWinDivertDLL locates WinDivert.dll beside the executable or in third_party.
func FindWinDivertDLL() (string, error) {
	candidates := []string{}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "WinDivert.dll"))
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, "WinDivert.dll"),
			filepath.Join(wd, "bin", "WinDivert.dll"),
			filepath.Join(wd, "third_party", "windivert", "WinDivert-2.2.2-A", "x64", "WinDivert.dll"),
		)
	}
	candidates = append(candidates, `d:\wash\wfp-vpn\third_party\windivert\WinDivert-2.2.2-A\x64\WinDivert.dll`)
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("WinDivert.dll not found beside executable or in third_party")
}

func ensureWinDivertLoaded() error {
	wdLoadOnce.Do(func() {
		dllPath, err := FindWinDivertDLL()
		if err != nil {
			wdLoadErr = err
			return
		}
		modWinDivert = windows.NewLazyDLL(dllPath)
		if err := modWinDivert.Load(); err != nil {
			wdLoadErr = fmt.Errorf("load %s: %w", dllPath, err)
			return
		}
		procWinDivertOpen = modWinDivert.NewProc("WinDivertOpen")
		procWinDivertRecv = modWinDivert.NewProc("WinDivertRecv")
		procWinDivertSend = modWinDivert.NewProc("WinDivertSend")
		procWinDivertShutdown = modWinDivert.NewProc("WinDivertShutdown")
		procWinDivertClose = modWinDivert.NewProc("WinDivertClose")
		procWinDivertCalcCsum = modWinDivert.NewProc("WinDivertHelperCalcChecksums")
		procWinDivertParseIPv6 = modWinDivert.NewProc("WinDivertHelperParseIPv6Address")
	})
	return wdLoadErr
}

func winDivertOpen(filter string, layer uint32, priority int16, flags uint64) (windows.Handle, error) {
	if err := ensureWinDivertLoaded(); err != nil {
		return windows.InvalidHandle, err
	}
	fBytes := append([]byte(filter), 0)
	r1, _, e1 := procWinDivertOpen.Call(
		uintptr(unsafe.Pointer(&fBytes[0])),
		uintptr(layer),
		uintptr(uint16(priority)),
		uintptr(flags),
	)
	runtime.KeepAlive(fBytes)
	if r1 == uintptr(windows.InvalidHandle) || r1 == 0 {
		return windows.InvalidHandle, fmt.Errorf("WinDivertOpen(%q, layer=%d): %w", filter, layer, e1)
	}
	return windows.Handle(r1), nil
}

func winDivertRecv(h windows.Handle, buf []byte, addr *WinDivertAddress) (int, error) {
	if len(buf) == 0 {
		r1, _, e1 := procWinDivertRecv.Call(
			uintptr(h),
			0,
			0,
			0,
			uintptr(unsafe.Pointer(addr)),
		)
		if r1 == 0 {
			return 0, e1
		}
		return 0, nil
	}
	var recvLen uint32
	r1, _, e1 := procWinDivertRecv.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, e1
	}
	return int(recvLen), nil
}

func winDivertSend(h windows.Handle, pkt []byte, addr *WinDivertAddress) error {
	if len(pkt) == 0 {
		return nil
	}
	var sendLen uint32
	r1, _, e1 := procWinDivertSend.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return e1
	}
	return nil
}

func winDivertShutdown(h windows.Handle, how uint32) error {
	if h == windows.InvalidHandle || h == 0 {
		return nil
	}
	r1, _, e1 := procWinDivertShutdown.Call(uintptr(h), uintptr(how))
	if r1 == 0 {
		return e1
	}
	return nil
}

func winDivertClose(h windows.Handle) error {
	if h == windows.InvalidHandle || h == 0 {
		return nil
	}
	r1, _, e1 := procWinDivertClose.Call(uintptr(h))
	if r1 == 0 {
		return e1
	}
	return nil
}

func winDivertCalcChecksums(pkt []byte, addr *WinDivertAddress) {
	if len(pkt) == 0 || procWinDivertCalcCsum == nil {
		return
	}
	_, _, _ = procWinDivertCalcCsum.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(addr)),
		0,
	)
}

func winDivertParseIPv6Address(s string) ([4]uint32, bool) {
	var out [4]uint32
	if err := ensureWinDivertLoaded(); err != nil || procWinDivertParseIPv6 == nil {
		return out, false
	}
	strBytes := append([]byte(s), 0)
	r1, _, _ := procWinDivertParseIPv6.Call(
		uintptr(unsafe.Pointer(&strBytes[0])),
		uintptr(unsafe.Pointer(&out[0])),
	)
	runtime.KeepAlive(strBytes)
	return out, r1 != 0
}
