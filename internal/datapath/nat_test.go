//go:build windows

// File: internal/datapath/nat_test.go
// Purpose: Unit tests for WinDivertAddress layout and SocketData IPv6 word order,
// NATTable round-trip + inbound MSS clamping, and WinDivert handle opening.

package datapath

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/wfp"
)

func TestWinDivertAddressSize(t *testing.T) {
	if got := unsafe.Sizeof(WinDivertAddress{}); got != 80 {
		t.Fatalf("WinDivertAddress size = %d, want 80", got)
	}
}

func packSocketAddrs(addr *WinDivertAddress, local, remote [4]uint32) {
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(addr.Data[20+i*4:24+i*4], local[i])
		binary.LittleEndian.PutUint32(addr.Data[36+i*4:40+i*4], remote[i])
	}
}

func TestWinDivertSocketDataAddrOrder(t *testing.T) {
	var addr WinDivertAddress
	packSocketAddrs(&addr,
		[4]uint32{0xc0a8e6a4, 0x0000ffff, 0, 0}, // ::ffff:192.168.230.164
		[4]uint32{0x01010101, 0x0000ffff, 0, 0}, // ::ffff:1.1.1.1
	)
	binary.LittleEndian.PutUint32(addr.Data[16:20], 1234)
	binary.LittleEndian.PutUint16(addr.Data[52:54], 54321)
	binary.LittleEndian.PutUint16(addr.Data[54:56], 443)
	addr.Data[56] = 6

	sd := addr.SocketData()
	if want := netip.MustParseAddr("192.168.230.164"); sd.LocalAddr != want {
		t.Fatalf("LocalAddr = %v, want %v", sd.LocalAddr, want)
	}
	if want := netip.MustParseAddr("1.1.1.1"); sd.RemoteAddr != want {
		t.Fatalf("RemoteAddr = %v, want %v", sd.RemoteAddr, want)
	}
	if sd.ProcessID != 1234 || sd.LocalPort != 54321 || sd.RemotePort != 443 || sd.Protocol != 6 {
		t.Fatalf("unexpected socket metadata: %+v", sd)
	}

	var addrV6 WinDivertAddress
	packSocketAddrs(&addrV6,
		[4]uint32{0x00000001, 0, 0, 0x20010db8}, // 2001:db8::1
		[4]uint32{},
	)
	sd6 := addrV6.SocketData()
	if want := netip.MustParseAddr("2001:db8::1"); sd6.LocalAddr != want {
		t.Fatalf("IPv6 LocalAddr = %v, want %v", sd6.LocalAddr, want)
	}

	if ensureWinDivertLoaded() == nil {
		for _, tc := range []struct {
			input string
			want  netip.Addr
		}{
			{input: "::ffff:192.168.230.164", want: netip.MustParseAddr("192.168.230.164")},
			{input: "2001:db8::1", want: netip.MustParseAddr("2001:db8::1")},
		} {
			words, ok := winDivertParseIPv6Address(tc.input)
			if !ok {
				t.Fatalf("winDivertParseIPv6Address(%q) failed", tc.input)
			}
			var dllAddr WinDivertAddress
			packSocketAddrs(&dllAddr, words, [4]uint32{})
			if got := dllAddr.SocketData().LocalAddr; got != tc.want {
				t.Fatalf("WinDivertHelperParseIPv6Address(%q) words=%#v -> SocketData().LocalAddr=%v, want %v",
					tc.input, words, got, tc.want)
			}
		}
	}
}

func TestNATRoundTripAndMSSClamp(t *testing.T) {
	nat := NewNATTable()
	origSrc := netip.MustParseAddr("192.168.1.50")
	tunAddr := netip.MustParseAddr("10.66.66.2")
	remote := netip.MustParseAddr("93.184.216.34")

	pkt := buildIPv4TCPSYN(origSrc.As4(), remote.As4(), 52000, 443, 1460)
	if !nat.Outbound(pkt, 46, 0, tunAddr, netip.Addr{}, 1420) {
		t.Fatalf("NAT Outbound returned false")
	}

	metaOut, err := ParseIPHeader(pkt)
	if err != nil {
		t.Fatalf("ParseIPHeader after Outbound: %v", err)
	}
	if metaOut.Key.SrcAddr != tunAddr {
		t.Fatalf("SrcAddr after Outbound = %v, want %v", metaOut.Key.SrcAddr, tunAddr)
	}
	gotMSS := binary.BigEndian.Uint16(pkt[20+22 : 20+24])
	if gotMSS != 1380 {
		t.Fatalf("TCP MSS after Outbound = %d, want 1380", gotMSS)
	}

	// Construct reply SYN-ACK packet from remote -> tunAddr:mappedPort.
	reply := buildIPv4TCPSYN(remote.As4(), tunAddr.As4(), 443, metaOut.Key.SrcPort, 1460)
	ifIdx, subIfIdx, ok := nat.Inbound(reply, 1280)
	if !ok {
		t.Fatalf("NAT Inbound returned false")
	}
	if ifIdx != 46 || subIfIdx != 0 {
		t.Fatalf("unexpected interface indices (%d, %d)", ifIdx, subIfIdx)
	}
	gotReplyMSS := binary.BigEndian.Uint16(reply[20+22 : 20+24])
	if gotReplyMSS != 1240 {
		t.Fatalf("TCP MSS after Inbound = %d, want 1240", gotReplyMSS)
	}
	metaIn, err := ParseIPHeader(reply)
	if err != nil {
		t.Fatalf("ParseIPHeader after Inbound: %v", err)
	}
	if metaIn.Key.DstAddr != origSrc || metaIn.Key.DstPort != 52000 {
		t.Fatalf("Inbound restored dst=(%v:%d), want (%v:52000)", metaIn.Key.DstAddr, metaIn.Key.DstPort, origSrc)
	}

	RecalcIPv4Checksums(reply)
	if binary.BigEndian.Uint16(reply[10:12]) == 0 {
		t.Fatalf("expected non-zero IPv4 header checksum")
	}
}

func TestWinDivertLoadAndOpen(t *testing.T) {
	if !wfp.IsAdmin() {
		t.Skip("requires Administrator privileges")
	}
	sockH, err := winDivertOpen("true", winDivertLayerSocket, 0, winDivertFlagSniff|winDivertFlagRecvOnly)
	if err != nil {
		t.Fatalf("winDivertOpen(SOCKET): %v", err)
	}
	_ = winDivertShutdown(sockH, winDivertShutdownBoth)
	if err := winDivertClose(sockH); err != nil {
		t.Fatalf("winDivertClose(SOCKET): %v", err)
	}

	for _, policy := range []config.IPv6Policy{config.IPv6Block, config.IPv6Tunnel} {
		filter := BuildWinDivertNetworkFilter(policy, 51820)
		netH, err := winDivertOpen(filter, winDivertLayerNetwork, 0, 0)
		if err != nil {
			t.Fatalf("winDivertOpen(NETWORK, %s, %q): %v", policy, filter, err)
		}
		_ = winDivertShutdown(netH, winDivertShutdownBoth)
		if err := winDivertClose(netH); err != nil {
			t.Fatalf("winDivertClose(NETWORK, %s): %v", policy, err)
		}
	}
}
