//go:build windows

// File: internal/classifier/table_windows.go
// Purpose: Resolves active IPv4/IPv6 TCP and UDP flows to owning PIDs via Windows
// GetExtendedTcpTable and GetExtendedUdpTable snapshots.

package classifier

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/local/wfp-vpn/internal/datapath"
)

var (
	modiphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTbl  = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTbl  = modiphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID
)

// Exact Windows SDK row layouts for GetExtendedTcpTable / GetExtendedUdpTable.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr [4]byte
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

// ActiveFlow represents an active OS socket entry mapped to its owning PID.
type ActiveFlow struct {
	Key datapath.FlowKey
	PID uint32
}

type tcp4Tuple struct {
	localAddr  [4]byte
	localPort  uint16
	remoteAddr [4]byte
	remotePort uint16
}

type tcp4Partial struct {
	localPort  uint16
	remoteAddr [4]byte
	remotePort uint16
}

type tcp6Tuple struct {
	localAddr  [16]byte
	localPort  uint16
	remoteAddr [16]byte
	remotePort uint16
}

type tcp6Partial struct {
	localPort  uint16
	remoteAddr [16]byte
	remotePort uint16
}

type udp4Key struct {
	localAddr [4]byte
	localPort uint16
}

type udp6Key struct {
	localAddr [16]byte
	localPort uint16
}

type flowSnapshot struct {
	tcp4Exact   map[tcp4Tuple]uint32
	tcp4Partial map[tcp4Partial]uint32
	tcp6Exact   map[tcp6Tuple]uint32
	tcp6Partial map[tcp6Partial]uint32
	udp4        map[udp4Key]uint32
	udp6        map[udp6Key]uint32
	builtAt     time.Time
}

// FlowResolver maps outbound IPv4 and IPv6 5-tuples to owning Windows PIDs using IP Helper tables.
type FlowResolver struct {
	cacheTTL time.Duration
	mu       sync.RWMutex
	snap     *flowSnapshot
}

// NewFlowResolver constructs a FlowResolver with the specified snapshot cache TTL.
func NewFlowResolver(cacheTTL time.Duration) *FlowResolver {
	if cacheTTL <= 0 {
		cacheTTL = 250 * time.Millisecond
	}
	return &FlowResolver{cacheTTL: cacheTTL}
}

func decodeMIBPort(raw uint32) uint16 {
	return uint16(raw&0xff)<<8 | uint16((raw>>8)&0xff)
}

// LookupPID returns the owning PID for an outbound 5-tuple, refreshing the IP Helper snapshot on miss.
func (r *FlowResolver) LookupPID(key datapath.FlowKey) (uint32, bool) {
	snap := r.getSnapshot(false)
	if pid, ok := lookupInSnapshot(snap, key); ok {
		return pid, true
	}
	// Cache miss: refresh immediately in case the socket was just opened.
	snap = r.getSnapshot(true)
	return lookupInSnapshot(snap, key)
}

func lookupInSnapshot(s *flowSnapshot, key datapath.FlowKey) (uint32, bool) {
	if s == nil {
		return 0, false
	}
	switch key.Proto {
	case datapath.ProtoTCP:
		if !key.IsIPv6 {
			if !key.SrcAddr.Is4() || !key.DstAddr.Is4() {
				return 0, false
			}
			sa := key.SrcAddr.As4()
			da := key.DstAddr.As4()
			if pid, ok := s.tcp4Exact[tcp4Tuple{sa, key.SrcPort, da, key.DstPort}]; ok {
				return pid, true
			}
			if pid, ok := s.tcp4Partial[tcp4Partial{key.SrcPort, da, key.DstPort}]; ok {
				return pid, true
			}
			return 0, false
		}
		if !key.SrcAddr.Is6() || !key.DstAddr.Is6() {
			return 0, false
		}
		sa := key.SrcAddr.As16()
		da := key.DstAddr.As16()
		if pid, ok := s.tcp6Exact[tcp6Tuple{sa, key.SrcPort, da, key.DstPort}]; ok {
			return pid, true
		}
		if pid, ok := s.tcp6Partial[tcp6Partial{key.SrcPort, da, key.DstPort}]; ok {
			return pid, true
		}
		return 0, false

	case datapath.ProtoUDP:
		if !key.IsIPv6 {
			if !key.SrcAddr.Is4() {
				return 0, false
			}
			sa := key.SrcAddr.As4()
			if pid, ok := s.udp4[udp4Key{sa, key.SrcPort}]; ok {
				return pid, true
			}
			if pid, ok := s.udp4[udp4Key{[4]byte{}, key.SrcPort}]; ok {
				return pid, true
			}
			return 0, false
		}
		if !key.SrcAddr.Is6() {
			return 0, false
		}
		sa := key.SrcAddr.As16()
		if pid, ok := s.udp6[udp6Key{sa, key.SrcPort}]; ok {
			return pid, true
		}
		if pid, ok := s.udp6[udp6Key{[16]byte{}, key.SrcPort}]; ok {
			return pid, true
		}
		return 0, false

	default:
		return 0, false
	}
}

func (r *FlowResolver) getSnapshot(force bool) *flowSnapshot {
	now := time.Now()
	if !force {
		r.mu.RLock()
		if r.snap != nil && now.Sub(r.snap.builtAt) < r.cacheTTL {
			s := r.snap
			r.mu.RUnlock()
			return s
		}
		r.mu.RUnlock()
	}

	s, _ := buildFlowSnapshot()
	if s != nil {
		r.mu.Lock()
		r.snap = s
		r.mu.Unlock()
	}
	return s
}

func buildFlowSnapshot() (*flowSnapshot, error) {
	s := &flowSnapshot{
		tcp4Exact:   make(map[tcp4Tuple]uint32, 128),
		tcp4Partial: make(map[tcp4Partial]uint32, 128),
		tcp6Exact:   make(map[tcp6Tuple]uint32, 32),
		tcp6Partial: make(map[tcp6Partial]uint32, 32),
		udp4:        make(map[udp4Key]uint32, 64),
		udp6:        make(map[udp6Key]uint32, 32),
		builtAt:     time.Now(),
	}

	var firstErr error
	if rows, err := queryTCP4Rows(); err == nil {
		for _, row := range rows {
			lp := decodeMIBPort(row.LocalPort)
			rp := decodeMIBPort(row.RemotePort)
			s.tcp4Exact[tcp4Tuple{row.LocalAddr, lp, row.RemoteAddr, rp}] = row.OwningPID
			s.tcp4Partial[tcp4Partial{lp, row.RemoteAddr, rp}] = row.OwningPID
		}
	} else {
		firstErr = err
	}

	if rows, err := queryTCP6Rows(); err == nil {
		for _, row := range rows {
			lp := decodeMIBPort(row.LocalPort)
			rp := decodeMIBPort(row.RemotePort)
			s.tcp6Exact[tcp6Tuple{row.LocalAddr, lp, row.RemoteAddr, rp}] = row.OwningPID
			s.tcp6Partial[tcp6Partial{lp, row.RemoteAddr, rp}] = row.OwningPID
		}
	} else if firstErr == nil {
		firstErr = err
	}

	if rows, err := queryUDP4Rows(); err == nil {
		for _, row := range rows {
			lp := decodeMIBPort(row.LocalPort)
			s.udp4[udp4Key{row.LocalAddr, lp}] = row.OwningPID
		}
	} else if firstErr == nil {
		firstErr = err
	}

	if rows, err := queryUDP6Rows(); err == nil {
		for _, row := range rows {
			lp := decodeMIBPort(row.LocalPort)
			s.udp6[udp6Key{row.LocalAddr, lp}] = row.OwningPID
		}
	} else if firstErr == nil {
		firstErr = err
	}

	return s, firstErr
}

// ListActiveFlows returns the current TCP and UDP socket entries from the OS tables.
func ListActiveFlows(includeV6 bool) ([]ActiveFlow, error) {
	var flows []ActiveFlow

	tcp4, err := queryTCP4Rows()
	if err != nil {
		return nil, err
	}
	for _, row := range tcp4 {
		flows = append(flows, ActiveFlow{
			PID: row.OwningPID,
			Key: datapath.FlowKey{
				IsIPv6:  false,
				Proto:   datapath.ProtoTCP,
				SrcAddr: netip.AddrFrom4(row.LocalAddr),
				SrcPort: decodeMIBPort(row.LocalPort),
				DstAddr: netip.AddrFrom4(row.RemoteAddr),
				DstPort: decodeMIBPort(row.RemotePort),
			},
		})
	}

	udp4, err := queryUDP4Rows()
	if err != nil {
		return nil, err
	}
	for _, row := range udp4 {
		flows = append(flows, ActiveFlow{
			PID: row.OwningPID,
			Key: datapath.FlowKey{
				IsIPv6:  false,
				Proto:   datapath.ProtoUDP,
				SrcAddr: netip.AddrFrom4(row.LocalAddr),
				SrcPort: decodeMIBPort(row.LocalPort),
				DstAddr: netip.IPv4Unspecified(),
			},
		})
	}

	if includeV6 {
		if tcp6, err := queryTCP6Rows(); err == nil {
			for _, row := range tcp6 {
				flows = append(flows, ActiveFlow{
					PID: row.OwningPID,
					Key: datapath.FlowKey{
						IsIPv6:  true,
						Proto:   datapath.ProtoTCP,
						SrcAddr: netip.AddrFrom16(row.LocalAddr),
						SrcPort: decodeMIBPort(row.LocalPort),
						DstAddr: netip.AddrFrom16(row.RemoteAddr),
						DstPort: decodeMIBPort(row.RemotePort),
					},
				})
			}
		}
		if udp6, err := queryUDP6Rows(); err == nil {
			for _, row := range udp6 {
				flows = append(flows, ActiveFlow{
					PID: row.OwningPID,
					Key: datapath.FlowKey{
						IsIPv6:  true,
						Proto:   datapath.ProtoUDP,
						SrcAddr: netip.AddrFrom16(row.LocalAddr),
						SrcPort: decodeMIBPort(row.LocalPort),
						DstAddr: netip.IPv6Unspecified(),
					},
				})
			}
		}
	}

	return flows, nil
}

func queryExtendedTable(proc *windows.LazyProc, af uint32, tableClass uint32) ([]byte, error) {
	size := uint32(16 * 1024)
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE (no sorting needed)
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if r1 == 0 {
			if int(size) > len(buf) {
				size = uint32(len(buf))
			}
			return buf[:size], nil
		}
		if r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			if size < uint32(len(buf)) {
				size = uint32(len(buf)) * 2
			} else {
				size += 4096
			}
			continue
		}
		return nil, fmt.Errorf("%s(af=%d, class=%d): error %d", proc.Name, af, tableClass, r1)
	}
	return nil, errors.New("exceeded buffer retries querying IP helper table")
}

func parseTableRows[T any](buf []byte) ([]T, error) {
	if len(buf) < 4 {
		return nil, nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if count == 0 {
		return nil, nil
	}
	var zero T
	rowSize := int(unsafe.Sizeof(zero))
	needed := 4 + int(count)*rowSize
	if needed > len(buf) {
		count = uint32((len(buf) - 4) / rowSize)
	}
	rows := unsafe.Slice((*T)(unsafe.Pointer(&buf[4])), count)
	out := make([]T, len(rows))
	copy(out, rows)
	return out, nil
}

func queryTCP4Rows() ([]mibTCPRowOwnerPID, error) {
	buf, err := queryExtendedTable(procGetExtendedTcpTbl, windows.AF_INET, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	return parseTableRows[mibTCPRowOwnerPID](buf)
}

func queryTCP6Rows() ([]mibTCP6RowOwnerPID, error) {
	buf, err := queryExtendedTable(procGetExtendedTcpTbl, windows.AF_INET6, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	return parseTableRows[mibTCP6RowOwnerPID](buf)
}

func queryUDP4Rows() ([]mibUDPRowOwnerPID, error) {
	buf, err := queryExtendedTable(procGetExtendedUdpTbl, windows.AF_INET, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	return parseTableRows[mibUDPRowOwnerPID](buf)
}

func queryUDP6Rows() ([]mibUDP6RowOwnerPID, error) {
	buf, err := queryExtendedTable(procGetExtendedUdpTbl, windows.AF_INET6, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	return parseTableRows[mibUDP6RowOwnerPID](buf)
}
