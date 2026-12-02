//go:build windows

// File: internal/classifier/classifier_test.go
// Purpose: Unit tests for IP Helper socket-table struct sizes, live TCP/UDP PID lookup,
// and AppMatcher path/name/pid matching and self-exclusion.

package classifier

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/local/wfp-vpn/internal/datapath"
)

func TestStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(mibTCPRowOwnerPID{}); got != 24 {
		t.Fatalf("mibTCPRowOwnerPID size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(mibTCP6RowOwnerPID{}); got != 56 {
		t.Fatalf("mibTCP6RowOwnerPID size = %d, want 56", got)
	}
	if got := unsafe.Sizeof(mibUDPRowOwnerPID{}); got != 12 {
		t.Fatalf("mibUDPRowOwnerPID size = %d, want 12", got)
	}
	if got := unsafe.Sizeof(mibUDP6RowOwnerPID{}); got != 28 {
		t.Fatalf("mibUDP6RowOwnerPID size = %d, want 28", got)
	}
}

func TestLookupPIDLiveTCPAndUDP(t *testing.T) {
	wantPID := uint32(os.Getpid())
	resolver := NewFlowResolver(250 * time.Millisecond)

	// Live IPv4 TCP connection on loopback.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp4: %v", err)
	}
	defer cli.Close()
	srv := <-accepted
	defer srv.Close()

	laddr := cli.LocalAddr().(*net.TCPAddr).AddrPort()
	raddr := cli.RemoteAddr().(*net.TCPAddr).AddrPort()
	tcpKey := datapath.FlowKey{
		IsIPv6:  false,
		Proto:   datapath.ProtoTCP,
		SrcAddr: laddr.Addr(),
		SrcPort: laddr.Port(),
		DstAddr: raddr.Addr(),
		DstPort: raddr.Port(),
	}
	gotPID, ok := resolver.LookupPID(tcpKey)
	if !ok || gotPID != wantPID {
		t.Fatalf("LookupPID(tcp4 %v -> %v) = (%d, %v), want (%d, true)", laddr, raddr, gotPID, ok, wantPID)
	}

	// Live IPv4 UDP socket on loopback.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer udpConn.Close()

	uaddr := udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
	udpKey := datapath.FlowKey{
		IsIPv6:  false,
		Proto:   datapath.ProtoUDP,
		SrcAddr: uaddr.Addr(),
		SrcPort: uaddr.Port(),
		DstAddr: netip.MustParseAddr("127.0.0.1"),
		DstPort: 5353,
	}
	gotPID, ok = resolver.LookupPID(udpKey)
	if !ok || gotPID != wantPID {
		t.Fatalf("LookupPID(udp4 %v) = (%d, %v), want (%d, true)", uaddr, gotPID, ok, wantPID)
	}

	// Live IPv6 UDP socket if loopback IPv6 is enabled on host.
	if udp6Conn, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		defer udp6Conn.Close()
		u6 := udp6Conn.LocalAddr().(*net.UDPAddr).AddrPort()
		udp6Key := datapath.FlowKey{
			IsIPv6:  true,
			Proto:   datapath.ProtoUDP,
			SrcAddr: u6.Addr(),
			SrcPort: u6.Port(),
			DstAddr: netip.MustParseAddr("::1"),
			DstPort: 5353,
		}
		got6, ok6 := resolver.LookupPID(udp6Key)
		if !ok6 || got6 != wantPID {
			t.Fatalf("LookupPID(udp6 %v) = (%d, %v), want (%d, true)", u6, got6, ok6, wantPID)
		}
	}
}

func TestAppMatcherSelfExclusionAndMatch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	selfPID := uint32(os.Getpid())

	// ExcludeSelf: true must never match self even when exe path is listed.
	mExcluded := NewAppMatcher(MatcherConfig{
		Targets:     []string{exe},
		ExcludeSelf: true,
	})
	if matched, _ := mExcluded.MatchPID(selfPID); matched {
		t.Fatalf("expected ExcludeSelf=true to never match self PID %d", selfPID)
	}

	// ExcludeSelf: false should match by full path and by basename.
	mByPath := NewAppMatcher(MatcherConfig{
		Targets:     []string{exe},
		ExcludeSelf: false,
	})
	matched, info := mByPath.MatchPID(selfPID)
	if !matched {
		t.Fatalf("expected match by full path %q (resolved=%q)", exe, info.ExePath)
	}

	mByName := NewAppMatcher(MatcherConfig{
		Targets:     []string{filepath.Base(exe)},
		ExcludeSelf: false,
	})
	if matched, info := mByName.MatchPID(selfPID); !matched {
		t.Fatalf("expected match by basename %q (resolved=%q)", filepath.Base(exe), info.BaseName)
	}

	mByPID := NewAppMatcher(MatcherConfig{
		Targets:     []string{fmt.Sprintf("pid:%d", selfPID)},
		ExcludeSelf: false,
	})
	if matched, _ := mByPID.MatchPID(selfPID); !matched {
		t.Fatalf("expected match by pid:%d", selfPID)
	}
	if matched, _ := mByPID.MatchPID(selfPID + 1); matched {
		t.Fatalf("did not expect pid:%d to match %d", selfPID, selfPID+1)
	}
}
