// File: internal/datapath/packet.go
// Purpose: Implements IPv4/IPv6 header parsing, TCP MSS clamping, oversized LSO TCP
// segmentation, and AllowedIPs / DNS redirection routing decisions.

package datapath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/local/wfp-vpn/internal/config"
)

const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// PacketMeta holds family-agnostic L3/L4 metadata parsed from a raw IP packet.
type PacketMeta struct {
	Key       FlowKey
	HeaderLen int
	TCPFlags  uint8
}

// ParseIPHeader extracts L3/L4 flow metadata from an IPv4 or IPv6 packet.
func ParseIPHeader(pkt []byte) (PacketMeta, error) {
	if len(pkt) < 1 {
		return PacketMeta{}, errors.New("empty packet")
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		return parseIPv4(pkt)
	case 6:
		return parseIPv6(pkt)
	default:
		return PacketMeta{}, fmt.Errorf("unsupported IP version %d", version)
	}
}

func parseIPv4(pkt []byte) (PacketMeta, error) {
	if len(pkt) < 20 {
		return PacketMeta{}, errors.New("truncated IPv4 header")
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return PacketMeta{}, fmt.Errorf("invalid IPv4 IHL %d (len=%d)", ihl, len(pkt))
	}
	proto := pkt[9]
	src, _ := netip.AddrFromSlice(pkt[12:16])
	dst, _ := netip.AddrFromSlice(pkt[16:20])

	meta := PacketMeta{
		HeaderLen: ihl,
		Key: FlowKey{
			IsIPv6:  false,
			Proto:   proto,
			SrcAddr: src,
			DstAddr: dst,
		},
	}

	// Only parse L4 ports on the initial fragment (fragment offset == 0).
	fragOffset := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOffset == 0 {
		parseL4(pkt[ihl:], proto, &meta)
	}
	return meta, nil
}

func parseIPv6(pkt []byte) (PacketMeta, error) {
	const v6HeaderLen = 40
	if len(pkt) < v6HeaderLen {
		return PacketMeta{}, errors.New("truncated IPv6 header")
	}
	proto := pkt[6]
	src, _ := netip.AddrFromSlice(pkt[8:24])
	dst, _ := netip.AddrFromSlice(pkt[24:40])

	meta := PacketMeta{
		HeaderLen: v6HeaderLen,
		Key: FlowKey{
			IsIPv6:  true,
			Proto:   proto,
			SrcAddr: src,
			DstAddr: dst,
		},
	}
	parseL4(pkt[v6HeaderLen:], proto, &meta)
	return meta, nil
}

func parseL4(l4 []byte, proto uint8, meta *PacketMeta) {
	switch proto {
	case ProtoTCP:
		if len(l4) >= 14 {
			meta.Key.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			meta.Key.DstPort = binary.BigEndian.Uint16(l4[2:4])
			meta.TCPFlags = l4[13]
		}
	case ProtoUDP:
		if len(l4) >= 4 {
			meta.Key.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			meta.Key.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	}
}

// MaxTCPMSS returns the maximum safe TCP MSS for the given IP family and tunnel MTU.
func MaxTCPMSS(isIPv6 bool, tunnelMTU int) uint16 {
	overhead := 40
	minMSS := 536
	if isIPv6 {
		overhead = 60
		minMSS = 1220
	}
	mss := tunnelMTU - overhead
	if mss < minMSS {
		mss = minMSS
	}
	if mss > 65535 {
		mss = 65535
	}
	return uint16(mss)
}

// ClampTCPMSS clamps the TCP MSS option in SYN packets so connections do not stall over WireGuard MTU.
// The caller is responsible for recalculating L4/L3 checksums if modified returns true.
func ClampTCPMSS(pkt []byte, tunnelMTU int) bool {
	meta, err := ParseIPHeader(pkt)
	if err != nil || meta.Key.Proto != ProtoTCP {
		return false
	}
	const tcpSYN = 0x02
	if meta.TCPFlags&tcpSYN == 0 {
		return false
	}
	l4 := pkt[meta.HeaderLen:]
	if len(l4) < 20 {
		return false
	}
	dataOffset := int(l4[12]>>4) * 4
	if dataOffset <= 20 || dataOffset > len(l4) {
		return false
	}
	targetMSS := MaxTCPMSS(meta.Key.IsIPv6, tunnelMTU)

	opts := l4[20:dataOffset]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // End of option list
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 2 && optLen == 4 { // MSS option
			curMSS := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if curMSS > targetMSS {
				binary.BigEndian.PutUint16(opts[i+2:i+4], targetMSS)
				return true
			}
			return false
		}
		i += optLen
	}
	return false
}

// SegmentOversizedTCP splits an oversized TCP packet (e.g., from NIC LSO/TSO)
// into MTU-compliant segments. If pkt already fits within mtu or is not a TCP
// packet with payload, it returns [][]byte{pkt}. Callers must recalculate L3/L4
// checksums on each returned segment.
func SegmentOversizedTCP(pkt []byte, mtu int) [][]byte {
	if mtu <= 0 || len(pkt) <= mtu {
		return [][]byte{pkt}
	}
	meta, err := ParseIPHeader(pkt)
	if err != nil || meta.Key.Proto != ProtoTCP {
		return [][]byte{pkt}
	}
	l4 := pkt[meta.HeaderLen:]
	if len(l4) < 20 {
		return [][]byte{pkt}
	}
	tcpHdrLen := int(l4[12]>>4) * 4
	if tcpHdrLen < 20 || meta.HeaderLen+tcpHdrLen >= len(pkt) {
		return [][]byte{pkt}
	}
	hdrLen := meta.HeaderLen + tcpHdrLen
	maxPayload := mtu - hdrLen
	if maxPayload <= 0 {
		return [][]byte{pkt}
	}

	payload := pkt[hdrLen:]
	baseSeq := binary.BigEndian.Uint32(l4[4:8])
	var baseID uint16
	if !meta.Key.IsIPv6 {
		baseID = binary.BigEndian.Uint16(pkt[4:6])
	}

	out := make([][]byte, 0, (len(payload)+maxPayload-1)/maxPayload)
	for off, idx := 0, 0; off < len(payload); off, idx = off+maxPayload, idx+1 {
		end := min(off+maxPayload, len(payload))
		chunk := payload[off:end]
		isLast := end == len(payload)

		seg := make([]byte, hdrLen+len(chunk))
		copy(seg[:hdrLen], pkt[:hdrLen])
		copy(seg[hdrLen:], chunk)

		if !meta.Key.IsIPv6 {
			binary.BigEndian.PutUint16(seg[2:4], uint16(len(seg)))
			binary.BigEndian.PutUint16(seg[4:6], baseID+uint16(idx))
		} else {
			binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)-40))
		}
		binary.BigEndian.PutUint32(seg[meta.HeaderLen+4:meta.HeaderLen+8], baseSeq+uint32(off))
		if !isLast {
			seg[meta.HeaderLen+13] &^= 0x09 // clear FIN (0x01) and PSH (0x08) on non-final segments
		}
		out = append(out, seg)
	}
	return out
}

type targetRouteAction uint8

const (
	routeTunnel targetRouteAction = iota
	routeBypass
	routeDrop
)

func prefixListContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// decideTargetPacket decides whether a matched target-app packet should be tunneled,
// bypassed to the default gateway, or dropped based on AllowedIPs, NonAllowedPolicy,
// and DNSRedirect. It also returns whether UDP:53 DNS redirection to tunnelDNS should apply.
func decideTargetPacket(
	key FlowKey,
	allowedIPs []netip.Prefix,
	nonAllowed config.NonAllowedPolicy,
	dnsRedirect bool,
	tunnelDNS netip.Addr,
) (action targetRouteAction, redirectDNS bool) {
	if dnsRedirect && !key.IsIPv6 && key.Proto == ProtoUDP && key.DstPort == 53 && tunnelDNS.Is4() {
		if prefixListContains(allowedIPs, tunnelDNS) {
			return routeTunnel, key.DstAddr != tunnelDNS
		}
	}
	if prefixListContains(allowedIPs, key.DstAddr) {
		return routeTunnel, false
	}
	if nonAllowed == config.NonAllowedBypass {
		return routeBypass, false
	}
	return routeDrop, false
}
