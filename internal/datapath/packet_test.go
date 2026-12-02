// File: internal/datapath/packet_test.go
// Purpose: Unit tests for dual-stack header parsing, MSS clamping, oversized TCP
// segmentation, and target-app AllowedIPs routing decisions.

package datapath

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/local/wfp-vpn/internal/config"
)

func buildIPv4TCPSYN(srcIP, dstIP [4]byte, srcPort, dstPort, mss uint16) []byte {
	pkt := make([]byte, 20+24)
	pkt[0] = 0x45 // v4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = ProtoTCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	l4 := pkt[20:]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	l4[12] = 6 << 4 // 24-byte TCP header
	l4[13] = 0x02   // SYN
	// TCP options: NOP, NOP? No, directly MSS (4 bytes)
	l4[20] = 2 // Kind = MSS
	l4[21] = 4 // Len = 4
	binary.BigEndian.PutUint16(l4[22:24], mss)
	return pkt
}

func buildIPv6TCPSYN(srcIP, dstIP [16]byte, srcPort, dstPort, mss uint16) []byte {
	pkt := make([]byte, 40+24)
	pkt[0] = 0x60 // v6
	binary.BigEndian.PutUint16(pkt[4:6], 24)
	pkt[6] = ProtoTCP
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])

	l4 := pkt[40:]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	l4[12] = 6 << 4
	l4[13] = 0x02 // SYN
	l4[20] = 2
	l4[21] = 4
	binary.BigEndian.PutUint16(l4[22:24], mss)
	return pkt
}

func TestParseAndClampIPv4(t *testing.T) {
	src := netip.MustParseAddr("192.168.1.50").As4()
	dst := netip.MustParseAddr("93.184.216.34").As4()
	pkt := buildIPv4TCPSYN(src, dst, 51234, 443, 1460)

	meta, err := ParseIPHeader(pkt)
	if err != nil {
		t.Fatalf("ParseIPHeader v4 error: %v", err)
	}
	if meta.Key.IsIPv6 || meta.Key.Proto != ProtoTCP || meta.Key.SrcPort != 51234 || meta.Key.DstPort != 443 {
		t.Fatalf("unexpected v4 FlowKey: %+v", meta.Key)
	}
	if !ClampTCPMSS(pkt, 1420) {
		t.Fatalf("expected MSS clamping for 1460 -> 1380")
	}
	gotMSS := binary.BigEndian.Uint16(pkt[20+22 : 20+24])
	if gotMSS != 1380 {
		t.Fatalf("got MSS %d, want 1380", gotMSS)
	}

	// Already below target should not be modified.
	if ClampTCPMSS(pkt, 1420) {
		t.Fatalf("expected no modification when MSS already <= 1380")
	}
}

func TestParseAndClampIPv6(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2606:4700:4700::1111").As16()
	pkt := buildIPv6TCPSYN(src, dst, 60000, 443, 1440)

	meta, err := ParseIPHeader(pkt)
	if err != nil {
		t.Fatalf("ParseIPHeader v6 error: %v", err)
	}
	if !meta.Key.IsIPv6 || meta.Key.Proto != ProtoTCP || meta.Key.SrcPort != 60000 || meta.Key.DstPort != 443 {
		t.Fatalf("unexpected v6 FlowKey: %+v", meta.Key)
	}
	if !ClampTCPMSS(pkt, 1420) {
		t.Fatalf("expected MSS clamping for v6 1440 -> 1360")
	}
	gotMSS := binary.BigEndian.Uint16(pkt[40+22 : 40+24])
	if gotMSS != 1360 {
		t.Fatalf("got MSS %d, want 1360", gotMSS)
	}
}

func TestSegmentOversizedTCP(t *testing.T) {
	pkt := make([]byte, 2000)
	pkt[0] = 0x45 // IPv4, IHL=5 (20B)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 42)
	pkt[8] = 64
	pkt[9] = ProtoTCP
	srcIP := netip.MustParseAddr("172.16.0.2").As4()
	dstIP := netip.MustParseAddr("1.1.1.1").As4()
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	l4 := pkt[20:]
	binary.BigEndian.PutUint16(l4[0:2], 50000)
	binary.BigEndian.PutUint16(l4[2:4], 443)
	binary.BigEndian.PutUint32(l4[4:8], 1000)
	l4[12] = 5 << 4 // 20B TCP header -> 40B total headers
	l4[13] = 0x18   // PSH | ACK

	payload := pkt[40:]
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}

	segs := SegmentOversizedTCP(pkt, 1280)
	if len(segs) != 2 {
		t.Fatalf("len(segs) = %d, want 2", len(segs))
	}
	if len(segs[0]) != 1280 || binary.BigEndian.Uint16(segs[0][2:4]) != 1280 {
		t.Fatalf("seg[0] len=%d totalLen=%d, want 1280", len(segs[0]), binary.BigEndian.Uint16(segs[0][2:4]))
	}
	if id0 := binary.BigEndian.Uint16(segs[0][4:6]); id0 != 42 {
		t.Fatalf("seg[0] ID=%d, want 42", id0)
	}
	if seq0 := binary.BigEndian.Uint32(segs[0][24:28]); seq0 != 1000 {
		t.Fatalf("seg[0] Seq=%d, want 1000", seq0)
	}
	if fl0 := segs[0][33]; fl0 != 0x10 {
		t.Fatalf("seg[0] TCP flags=0x%02x, want 0x10 (ACK only)", fl0)
	}

	if len(segs[1]) != 760 || binary.BigEndian.Uint16(segs[1][2:4]) != 760 {
		t.Fatalf("seg[1] len=%d totalLen=%d, want 760", len(segs[1]), binary.BigEndian.Uint16(segs[1][2:4]))
	}
	if id1 := binary.BigEndian.Uint16(segs[1][4:6]); id1 != 43 {
		t.Fatalf("seg[1] ID=%d, want 43", id1)
	}
	if seq1 := binary.BigEndian.Uint32(segs[1][24:28]); seq1 != 2240 {
		t.Fatalf("seg[1] Seq=%d, want 2240", seq1)
	}
	if fl1 := segs[1][33]; fl1 != 0x18 {
		t.Fatalf("seg[1] TCP flags=0x%02x, want 0x18 (PSH|ACK)", fl1)
	}

	var reassembled []byte
	reassembled = append(reassembled, segs[0][40:]...)
	reassembled = append(reassembled, segs[1][40:]...)
	if !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembled payload mismatch (len %d vs %d)", len(reassembled), len(payload))
	}
}

func TestDecideTargetPacket(t *testing.T) {
	narrow := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")}
	full := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	tunnelDNS := netip.MustParseAddr("1.1.1.1")

	if act, redir := decideTargetPacket(FlowKey{
		Proto: ProtoTCP, DstAddr: netip.MustParseAddr("192.168.0.10"), DstPort: 443,
	}, narrow, config.NonAllowedDrop, true, tunnelDNS); act != routeTunnel || redir {
		t.Fatalf("in-subnet: got (%v,%v), want (routeTunnel,false)", act, redir)
	}

	if act, redir := decideTargetPacket(FlowKey{
		Proto: ProtoTCP, DstAddr: netip.MustParseAddr("1.1.1.1"), DstPort: 443,
	}, narrow, config.NonAllowedDrop, true, tunnelDNS); act != routeDrop || redir {
		t.Fatalf("out-subnet drop: got (%v,%v), want (routeDrop,false)", act, redir)
	}

	if act, redir := decideTargetPacket(FlowKey{
		Proto: ProtoTCP, DstAddr: netip.MustParseAddr("1.1.1.1"), DstPort: 443,
	}, narrow, config.NonAllowedBypass, true, tunnelDNS); act != routeBypass || redir {
		t.Fatalf("out-subnet bypass: got (%v,%v), want (routeBypass,false)", act, redir)
	}

	// DNS to local router when tunnelDNS is outside AllowedIPs must follow NonAllowedPolicy (never black-holed).
	dnsKey := FlowKey{Proto: ProtoUDP, DstAddr: netip.MustParseAddr("192.168.230.1"), DstPort: 53}
	if act, redir := decideTargetPacket(dnsKey, narrow, config.NonAllowedBypass, true, tunnelDNS); act != routeBypass || redir {
		t.Fatalf("narrow bypass DNS: got (%v,%v), want (routeBypass,false)", act, redir)
	}
	if act, redir := decideTargetPacket(dnsKey, narrow, config.NonAllowedDrop, true, tunnelDNS); act != routeDrop || redir {
		t.Fatalf("narrow drop DNS: got (%v,%v), want (routeDrop,false)", act, redir)
	}
	if act, redir := decideTargetPacket(dnsKey, full, config.NonAllowedDrop, true, tunnelDNS); act != routeTunnel || !redir {
		t.Fatalf("full tunnel DNS: got (%v,%v), want (routeTunnel,true)", act, redir)
	}
}
