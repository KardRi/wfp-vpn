// File: internal/datapath/nat.go
// Purpose: Implements stateful L3/L4 NAT and pure-Go IPv4 checksum recalculation for
// Mode B (WinDivert NIC-less) tunnel-address translation.

package datapath

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

type natForwardKey struct {
	IsIPv6   bool
	Proto    uint8
	OrigSrc  netip.Addr
	OrigPort uint16
	DstAddr  netip.Addr
	DstPort  uint16
}

type natReverseKey struct {
	IsIPv6     bool
	Proto      uint8
	MappedPort uint16
	RemoteAddr netip.Addr
	RemotePort uint16
}

type natEntry struct {
	origSrc     netip.Addr
	origPort    uint16
	origDst     netip.Addr
	mappedDst   netip.Addr
	mappedPort  uint16
	ifIdx       uint32
	subIfIdx    uint32
	lastSeen    time.Time
}

// NATTable maintains stateful L3/L4 NAT mappings for NIC-less (WinDivert) mode.
// Supports both IPv4 and IPv6 addresses via netip.Addr.
type NATTable struct {
	mu       sync.Mutex
	forward  map[natForwardKey]*natEntry
	reverse  map[natReverseKey]*natEntry
	nextPort uint16
}

// NewNATTable constructs an initialized NATTable.
func NewNATTable() *NATTable {
	return &NATTable{
		forward:  make(map[natForwardKey]*natEntry),
		reverse:  make(map[natReverseKey]*natEntry),
		nextPort: 40000,
	}
}

// Outbound rewrites an outbound packet's source IP (to tunnelAddr) and optionally
// overrides its destination IP (e.g., for DNS redirect), clamps TCP MSS, and records NAT state.
// Caller must recalculate L3/L4 checksums on pkt after this call.
func (n *NATTable) Outbound(
	pkt []byte,
	ifIdx, subIfIdx uint32,
	tunnelAddr netip.Addr,
	overrideDst netip.Addr,
	tunnelMTU int,
) bool {
	meta, err := ParseIPHeader(pkt)
	if err != nil {
		return false
	}
	if meta.Key.IsIPv6 != tunnelAddr.Is6() {
		return false
	}
	effectiveDst := meta.Key.DstAddr
	if overrideDst.IsValid() && overrideDst.Is6() == meta.Key.IsIPv6 {
		effectiveDst = overrideDst
	}

	now := time.Now()
	fkey := natForwardKey{
		IsIPv6:   meta.Key.IsIPv6,
		Proto:    meta.Key.Proto,
		OrigSrc:  meta.Key.SrcAddr,
		OrigPort: meta.Key.SrcPort,
		DstAddr:  meta.Key.DstAddr,
		DstPort:  meta.Key.DstPort,
	}

	n.mu.Lock()
	ent, ok := n.forward[fkey]
	if !ok {
		mappedPort := meta.Key.SrcPort
		rkey := natReverseKey{
			IsIPv6:     meta.Key.IsIPv6,
			Proto:      meta.Key.Proto,
			MappedPort: mappedPort,
			RemoteAddr: effectiveDst,
			RemotePort: meta.Key.DstPort,
		}
		if meta.Key.Proto == ProtoTCP || meta.Key.Proto == ProtoUDP {
			if existing, taken := n.reverse[rkey]; taken && existing.origSrc != meta.Key.SrcAddr {
				mappedPort = n.allocPortLocked(meta.Key.IsIPv6, meta.Key.Proto, effectiveDst, meta.Key.DstPort)
				rkey.MappedPort = mappedPort
			}
		}
		ent = &natEntry{
			origSrc:    meta.Key.SrcAddr,
			origPort:   meta.Key.SrcPort,
			origDst:    meta.Key.DstAddr,
			mappedDst:  effectiveDst,
			mappedPort: mappedPort,
			ifIdx:      ifIdx,
			subIfIdx:   subIfIdx,
			lastSeen:   now,
		}
		n.forward[fkey] = ent
		n.reverse[rkey] = ent
	} else {
		ent.lastSeen = now
		ent.ifIdx = ifIdx
		ent.subIfIdx = subIfIdx
	}
	mappedPort := ent.mappedPort
	mappedDst := ent.mappedDst
	n.mu.Unlock()

	writeSrcAddr(pkt, meta, tunnelAddr)
	if mappedDst != meta.Key.DstAddr {
		writeDstAddr(pkt, meta, mappedDst)
	}
	if mappedPort != meta.Key.SrcPort && (meta.Key.Proto == ProtoTCP || meta.Key.Proto == ProtoUDP) {
		binary.BigEndian.PutUint16(pkt[meta.HeaderLen:meta.HeaderLen+2], mappedPort)
	}
	ClampTCPMSS(pkt, tunnelMTU)
	return true
}

// Inbound reverses NAT on a decrypted packet from WireGuard, returning the original
// physical interface indices (ifIdx, subIfIdx) for WinDivert inbound reinjection.
// Caller must recalculate L3/L4 checksums on pkt after this call.
func (n *NATTable) Inbound(pkt []byte, tunnelMTU int) (ifIdx, subIfIdx uint32, ok bool) {
	meta, err := ParseIPHeader(pkt)
	if err != nil {
		return 0, 0, false
	}

	rkey := natReverseKey{
		IsIPv6:     meta.Key.IsIPv6,
		Proto:      meta.Key.Proto,
		MappedPort: meta.Key.DstPort,
		RemoteAddr: meta.Key.SrcAddr,
		RemotePort: meta.Key.SrcPort,
	}

	n.mu.Lock()
	ent, found := n.reverse[rkey]
	if !found {
		n.mu.Unlock()
		return 0, 0, false
	}
	ent.lastSeen = time.Now()
	origSrc := ent.origSrc
	origPort := ent.origPort
	origDst := ent.origDst
	mappedDst := ent.mappedDst
	ifIdx = ent.ifIdx
	subIfIdx = ent.subIfIdx
	n.mu.Unlock()

	writeDstAddr(pkt, meta, origSrc)
	if mappedDst != origDst {
		writeSrcAddr(pkt, meta, origDst)
	}
	if origPort != meta.Key.DstPort && (meta.Key.Proto == ProtoTCP || meta.Key.Proto == ProtoUDP) {
		binary.BigEndian.PutUint16(pkt[meta.HeaderLen+2:meta.HeaderLen+4], origPort)
	}
	if tunnelMTU > 0 {
		ClampTCPMSS(pkt, tunnelMTU)
	}
	return ifIdx, subIfIdx, true
}

// Prune removes NAT entries idle for longer than maxIdle.
func (n *NATTable) Prune(maxIdle time.Duration) int {
	cutoff := time.Now().Add(-maxIdle)
	n.mu.Lock()
	defer n.mu.Unlock()

	removed := 0
	for fk, ent := range n.forward {
		if ent.lastSeen.Before(cutoff) {
			delete(n.forward, fk)
			delete(n.reverse, natReverseKey{
				IsIPv6:     fk.IsIPv6,
				Proto:      fk.Proto,
				MappedPort: ent.mappedPort,
				RemoteAddr: ent.mappedDst,
				RemotePort: fk.DstPort,
			})
			removed++
		}
	}
	return removed
}

func (n *NATTable) allocPortLocked(isIPv6 bool, proto uint8, dst netip.Addr, dstPort uint16) uint16 {
	for i := 0; i < 20000; i++ {
		p := n.nextPort
		n.nextPort++
		if n.nextPort < 40000 || n.nextPort > 64000 {
			n.nextPort = 40000
		}
		rk := natReverseKey{
			IsIPv6:     isIPv6,
			Proto:      proto,
			MappedPort: p,
			RemoteAddr: dst,
			RemotePort: dstPort,
		}
		if _, exists := n.reverse[rk]; !exists {
			return p
		}
	}
	return n.nextPort
}

func writeSrcAddr(pkt []byte, meta PacketMeta, addr netip.Addr) {
	if !meta.Key.IsIPv6 && addr.Is4() && len(pkt) >= 20 {
		a4 := addr.As4()
		copy(pkt[12:16], a4[:])
	} else if meta.Key.IsIPv6 && addr.Is6() && len(pkt) >= 40 {
		a16 := addr.As16()
		copy(pkt[8:24], a16[:])
	}
}

func writeDstAddr(pkt []byte, meta PacketMeta, addr netip.Addr) {
	if !meta.Key.IsIPv6 && addr.Is4() && len(pkt) >= 20 {
		a4 := addr.As4()
		copy(pkt[16:20], a4[:])
	} else if meta.Key.IsIPv6 && addr.Is6() && len(pkt) >= 40 {
		a16 := addr.As16()
		copy(pkt[24:40], a16[:])
	}
}

// RewriteIPv4SrcAndChecksums updates the IPv4 source address and recomputes IP/TCP/UDP checksums.
func RewriteIPv4SrcAndChecksums(pkt []byte, newSrc netip.Addr) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || !newSrc.Is4() {
		return false
	}
	a4 := newSrc.As4()
	copy(pkt[12:16], a4[:])
	RecalcIPv4Checksums(pkt)
	return true
}

// RewriteIPv4DstAndChecksums updates the IPv4 destination address and recomputes IP/TCP/UDP checksums.
func RewriteIPv4DstAndChecksums(pkt []byte, newDst netip.Addr) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || !newDst.Is4() {
		return false
	}
	a4 := newDst.As4()
	copy(pkt[16:20], a4[:])
	RecalcIPv4Checksums(pkt)
	return true
}

// RecalcIPv4Checksums recomputes IPv4 header and TCP/UDP checksums in pure Go.
func RecalcIPv4Checksums(pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	// IPv4 header checksum
	pkt[10], pkt[11] = 0, 0
	var ipSum uint32
	for i := 0; i < ihl; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for ipSum > 0xffff {
		ipSum = (ipSum & 0xffff) + (ipSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(ipSum))

	proto := pkt[9]
	l4 := pkt[ihl:]
	switch proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return
		}
		l4[16], l4[17] = 0, 0
		cs := ipv4PseudoChecksum(pkt[12:16], pkt[16:20], ProtoTCP, l4)
		binary.BigEndian.PutUint16(l4[16:18], cs)
	case ProtoUDP:
		if len(l4) < 8 {
			return
		}
		l4[6], l4[7] = 0, 0
		cs := ipv4PseudoChecksum(pkt[12:16], pkt[16:20], ProtoUDP, l4)
		if cs == 0 {
			cs = 0xffff
		}
		binary.BigEndian.PutUint16(l4[6:8], cs)
	}
}

func ipv4PseudoChecksum(src, dst []byte, proto uint8, payload []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(proto)
	sum += uint32(len(payload))

	for i := 0; i+1 < len(payload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[i : i+2]))
	}
	if len(payload)%2 == 1 {
		sum += uint32(payload[len(payload)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
