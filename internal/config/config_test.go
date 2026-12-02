// File: internal/config/config_test.go
// Purpose: Unit tests covering WireGuard INI parsing, validation errors, IPv6Policy
// filtering, UAPI serialization, and AllowedIPs destination matching.

package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func genTestKeyBase64(t *testing.T) (string, Key) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(priv.Bytes())
	k, err := ParseKeyBase64(b64)
	if err != nil {
		t.Fatalf("parse generated key: %v", err)
	}
	return b64, k
}

func TestParseDualStackAndPolicyFiltering(t *testing.T) {
	privB64, privKey := genTestKeyBase64(t)
	pubB64, pubKey := genTestKeyBase64(t)
	pskB64, pskKey := genTestKeyBase64(t)

	ini := `
# Example dual-stack config
[Interface]
PrivateKey = ` + privB64 + `
Address = 10.66.66.2/32, fd42:42:42::2/64
DNS = 1.1.1.1
DNS = 2606:4700:4700::1111
MTU = 1380
ListenPort = 51820

[Peer]
PublicKey = ` + pubB64 + `
PresharedKey = ` + pskB64 + `
Endpoint = [2001:db8::1]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

	cfg, err := ParseWireGuardINI(strings.NewReader(ini))
	if err != nil {
		t.Fatalf("ParseWireGuardINI error: %v", err)
	}

	if cfg.Interface.PrivateKey != privKey {
		t.Fatalf("PrivateKey mismatch")
	}
	if len(cfg.Interface.Addresses) != 2 {
		t.Fatalf("expected 2 addresses preserved, got %d", len(cfg.Interface.Addresses))
	}
	if len(cfg.Interface.DNS) != 2 {
		t.Fatalf("expected 2 DNS preserved, got %d", len(cfg.Interface.DNS))
	}
	if cfg.Interface.MTU != 1380 || cfg.Interface.ListenPort != 51820 {
		t.Fatalf("unexpected MTU/ListenPort: %+v", cfg.Interface)
	}
	if len(cfg.Peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(cfg.Peers))
	}
	peer := cfg.Peers[0]
	if peer.PublicKey != pubKey || peer.PresharedKey == nil || *peer.PresharedKey != pskKey {
		t.Fatalf("peer keys mismatch")
	}
	if peer.EndpointRaw != "[2001:db8::1]:51820" {
		t.Fatalf("EndpointRaw = %q", peer.EndpointRaw)
	}
	if len(peer.AllowedIPs) != 2 {
		t.Fatalf("expected 2 AllowedIPs preserved, got %d", len(peer.AllowedIPs))
	}

	// Under IPv6Block (v1 default), only IPv4 should be active.
	v4Addrs := cfg.ActiveAddresses(IPv6Block)
	if len(v4Addrs) != 1 || v4Addrs[0] != netip.MustParseAddr("10.66.66.2") {
		t.Fatalf("unexpected IPv6Block ActiveAddresses: %v", v4Addrs)
	}
	v4DNS := cfg.ActiveDNS(IPv6Block)
	if len(v4DNS) != 1 || v4DNS[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("unexpected IPv6Block ActiveDNS: %v", v4DNS)
	}

	// Under IPv6Tunnel, both IPv4 and IPv6 should be active.
	dualAddrs := cfg.ActiveAddresses(IPv6Tunnel)
	if len(dualAddrs) != 2 {
		t.Fatalf("expected 2 ActiveAddresses under IPv6Tunnel, got %d", len(dualAddrs))
	}
	dualDNS := cfg.ActiveDNS(IPv6Tunnel)
	if len(dualDNS) != 2 {
		t.Fatalf("expected 2 ActiveDNS under IPv6Tunnel, got %d", len(dualDNS))
	}

	ep := map[int]netip.AddrPort{
		0: netip.MustParseAddrPort("203.0.113.10:51820"),
	}
	uapiBlock, err := cfg.BuildUAPI(ep, IPv6Block)
	if err != nil {
		t.Fatalf("BuildUAPI IPv6Block error: %v", err)
	}
	if len(privKey.Hex()) != 64 {
		t.Fatalf("expected 64-char hex key, got %d", len(privKey.Hex()))
	}
	if !strings.Contains(uapiBlock, "allowed_ip=0.0.0.0/0\n") || strings.Contains(uapiBlock, "allowed_ip=::/0") {
		t.Fatalf("unexpected UAPI under IPv6Block:\n%s", uapiBlock)
	}
	if !strings.Contains(uapiBlock, "preshared_key="+pskKey.Hex()+"\n") {
		t.Fatalf("missing preshared_key in UAPI:\n%s", uapiBlock)
	}

	uapiTunnel, err := cfg.BuildUAPI(ep, IPv6Tunnel)
	if err != nil {
		t.Fatalf("BuildUAPI IPv6Tunnel error: %v", err)
	}
	if !strings.Contains(uapiTunnel, "allowed_ip=0.0.0.0/0\n") || !strings.Contains(uapiTunnel, "allowed_ip=::/0\n") {
		t.Fatalf("unexpected UAPI under IPv6Tunnel:\n%s", uapiTunnel)
	}
}

func TestParseValidationErrors(t *testing.T) {
	privB64, _ := genTestKeyBase64(t)
	cases := []struct {
		name string
		ini  string
	}{
		{
			name: "missing private key",
			ini: `
[Interface]
Address = 10.0.0.2/32
[Peer]
PublicKey = ` + privB64 + `
`,
		},
		{
			name: "bad key",
			ini: `
[Interface]
PrivateKey = not-base64!!!
Address = 10.0.0.2/32
[Peer]
PublicKey = ` + privB64 + `
`,
		},
		{
			name: "missing peer",
			ini: `
[Interface]
PrivateKey = ` + privB64 + `
Address = 10.0.0.2/32
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseWireGuardINI(strings.NewReader(tc.ini)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAllowsDestination(t *testing.T) {
	privB64, _ := genTestKeyBase64(t)
	pubB64, _ := genTestKeyBase64(t)
	ini := `
[Interface]
PrivateKey = ` + privB64 + `
Address = 10.66.66.2/32
[Peer]
PublicKey = ` + pubB64 + `
Endpoint = 198.51.100.1:51820
AllowedIPs = 192.168.0.0/24, fd00::/64
`
	cfg, err := ParseWireGuardINI(strings.NewReader(ini))
	if err != nil {
		t.Fatalf("ParseWireGuardINI: %v", err)
	}
	if !cfg.AllowsDestination(netip.MustParseAddr("192.168.0.42"), IPv6Block) {
		t.Fatalf("expected 192.168.0.42 to be allowed")
	}
	if cfg.AllowsDestination(netip.MustParseAddr("1.1.1.1"), IPv6Block) {
		t.Fatalf("expected 1.1.1.1 not to be allowed")
	}
	if cfg.AllowsDestination(netip.MustParseAddr("fd00::1"), IPv6Block) {
		t.Fatalf("expected fd00::1 disallowed under IPv6Block")
	}
	if !cfg.AllowsDestination(netip.MustParseAddr("fd00::1"), IPv6Tunnel) {
		t.Fatalf("expected fd00::1 allowed under IPv6Tunnel")
	}
}
