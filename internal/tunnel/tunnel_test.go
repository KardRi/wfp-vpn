// File: internal/tunnel/tunnel_test.go
// Purpose: Loopback WireGuard two-peer handshake, HTTP-over-netstack, and RawTunnel
// packet exchange integration tests.

package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/local/wfp-vpn/internal/config"
)

func genKeypair(t *testing.T) (priv config.Key, pub config.Key) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub
}

func TestTwoPeerHandshakeAndHTTP(t *testing.T) {
	srvPriv, srvPub := genKeypair(t)
	cliPriv, cliPub := genKeypair(t)

	srvCfg := &config.WireGuardConfig{
		Interface: config.InterfaceConfig{
			PrivateKey: srvPriv,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.200.0.1/24")},
			MTU:        config.DefaultMTU,
		},
		Peers: []config.PeerConfig{
			{
				PublicKey:  cliPub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.200.0.2/32")},
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srvTun, err := Start(ctx, Options{
		Config:         srvCfg,
		IPv6Policy:     config.IPv6Block,
		PinPhysicalNIC: false,
		LogLevel:       device.LogLevelError,
	})
	if err != nil {
		t.Fatalf("start server tunnel: %v", err)
	}
	defer srvTun.Close()

	srvStats, err := srvTun.Stats()
	if err != nil || srvStats.ListenPort == 0 {
		t.Fatalf("server listen port invalid: stats=%+v err=%v", srvStats, err)
	}

	ln, err := srvTun.ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.200.0.1"), Port: 8080})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer ln.Close()

	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-over-wireguard")
		}),
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	cliCfg := &config.WireGuardConfig{
		Interface: config.InterfaceConfig{
			PrivateKey: cliPriv,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.200.0.2/24")},
			MTU:        config.DefaultMTU,
		},
		Peers: []config.PeerConfig{
			{
				PublicKey:   srvPub,
				EndpointRaw: fmt.Sprintf("127.0.0.1:%d", srvStats.ListenPort),
				AllowedIPs:  []netip.Prefix{netip.MustParsePrefix("10.200.0.0/24")},
			},
		},
	}

	cliTun, err := Start(ctx, Options{
		Config:         cliCfg,
		IPv6Policy:     config.IPv6Block,
		PinPhysicalNIC: false,
		LogLevel:       device.LogLevelError,
	})
	if err != nil {
		t.Fatalf("start client tunnel: %v", err)
	}
	defer cliTun.Close()

	resp, err := cliTun.HTTPClient(10 * time.Second).Get("http://10.200.0.1:8080/")
	if err != nil {
		t.Fatalf("HTTP GET over WireGuard failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok-over-wireguard" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}

	cliStats, err := cliTun.Stats()
	if err != nil {
		t.Fatalf("client Stats: %v", err)
	}
	if len(cliStats.Peers) != 1 {
		t.Fatalf("expected 1 peer in client stats, got %d", len(cliStats.Peers))
	}
	peer := cliStats.Peers[0]
	if peer.LastHandshakeSec == 0 || peer.RxBytes == 0 || peer.TxBytes == 0 {
		t.Fatalf("expected non-zero handshake and traffic counters, got %+v", peer)
	}
	t.Logf("WireGuard loopback OK: listenPort=%d handshake=%d tx=%d rx=%d",
		srvStats.ListenPort, peer.LastHandshakeSec, peer.TxBytes, peer.RxBytes)
}

func TestRawTunnelPacketExchange(t *testing.T) {
	srvPriv, srvPub := genKeypair(t)
	cliPriv, cliPub := genKeypair(t)

	received := make(chan []byte, 4)

	srvCfg := &config.WireGuardConfig{
		Interface: config.InterfaceConfig{
			PrivateKey: srvPriv,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.201.0.1/24")},
			MTU:        config.DefaultMTU,
		},
		Peers: []config.PeerConfig{
			{
				PublicKey:  cliPub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.201.0.2/32")},
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srvTun, err := StartRaw(ctx, RawOptions{
		Config:         srvCfg,
		IPv6Policy:     config.IPv6Block,
		PinPhysicalNIC: false,
		LogLevel:       device.LogLevelError,
		OnInbound: func(pkt []byte) {
			received <- pkt
		},
	})
	if err != nil {
		t.Fatalf("StartRaw server: %v", err)
	}
	defer srvTun.Close()

	port := srvTun.ListenPort()
	if port == 0 {
		t.Fatalf("expected non-zero server listen port")
	}

	cliCfg := &config.WireGuardConfig{
		Interface: config.InterfaceConfig{
			PrivateKey: cliPriv,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("10.201.0.2/24")},
			MTU:        config.DefaultMTU,
		},
		Peers: []config.PeerConfig{
			{
				PublicKey:   srvPub,
				EndpointRaw: fmt.Sprintf("127.0.0.1:%d", port),
				AllowedIPs:  []netip.Prefix{netip.MustParsePrefix("10.201.0.0/24")},
			},
		},
	}

	cliTun, err := StartRaw(ctx, RawOptions{
		Config:         cliCfg,
		IPv6Policy:     config.IPv6Block,
		PinPhysicalNIC: false,
		LogLevel:       device.LogLevelError,
	})
	if err != nil {
		t.Fatalf("StartRaw client: %v", err)
	}
	defer cliTun.Close()

	// Build a minimal valid IPv4 UDP packet from 10.201.0.2:12345 -> 10.201.0.1:5353.
	payload := []byte("raw-wg-hello")
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], netip.MustParseAddr("10.201.0.2").AsSlice())
	copy(pkt[16:20], netip.MustParseAddr("10.201.0.1").AsSlice())
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 5353)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)

	// IPv4 header checksum
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))

	if err := cliTun.InjectOutbound(pkt); err != nil {
		t.Fatalf("InjectOutbound: %v", err)
	}

	select {
	case got := <-received:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("received packet mismatch: got %x, want %x", got, pkt)
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("timed out waiting for RawTunnel packet delivery")
	}
}
