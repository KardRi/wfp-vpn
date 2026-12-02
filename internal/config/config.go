// File: internal/config/config.go
// Purpose: Parses wg-quick INI configurations into dual-stack WireGuard structs, enforces
// IPv6Policy and NonAllowedPolicy rules, checks AllowedIPs, and builds UAPI strings.

package config

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// IPv6Policy controls how IPv6 traffic and tunnel configuration are handled.
type IPv6Policy string

const (
	// IPv6Block keeps IPv4-only active in v1 and signals WFP/bind layers to block IPv6 leaks.
	IPv6Block IPv6Policy = "block"
	// IPv6Tunnel enables IPv6 addresses, DNS, and AllowedIPs inside the WireGuard tunnel.
	IPv6Tunnel IPv6Policy = "tunnel"
	// IPv6Bypass leaves IPv6 outside the tunnel (not recommended for privacy).
	IPv6Bypass IPv6Policy = "bypass"
)

// NonAllowedPolicy controls how packets from targeted apps destined outside Peer.AllowedIPs are handled.
type NonAllowedPolicy string

const (
	// NonAllowedDrop drops targeted-app packets destined outside AllowedIPs (strict kill-switch).
	NonAllowedDrop NonAllowedPolicy = "drop"
	// NonAllowedBypass sends targeted-app packets destined outside AllowedIPs via the default gateway / physical NIC.
	NonAllowedBypass NonAllowedPolicy = "bypass"
)

// Mode identifies the data-plane mode for the VPN.
type Mode string

const (
	ModeSelfTest Mode = "selftest"
	ModeNIC      Mode = "nic"
	ModeNICLess  Mode = "nicless"
)

const DefaultMTU = 1420

// Key holds a 32-byte Curve25519 / WireGuard key.
type Key [32]byte

// Hex returns the lowercase 64-character hexadecimal representation required by UAPI.
func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

// IsZero reports whether the key is all zeros.
func (k Key) IsZero() bool {
	var zero Key
	return k == zero
}

// ParseKeyBase64 decodes a standard WireGuard base64 key.
func ParseKeyBase64(s string) (Key, error) {
	var k Key
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != len(k) {
		return k, fmt.Errorf("invalid key length %d, want %d", len(raw), len(k))
	}
	copy(k[:], raw)
	return k, nil
}

// InterfaceConfig holds the local WireGuard [Interface] settings, preserving both IPv4 and IPv6.
type InterfaceConfig struct {
	PrivateKey Key
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	ListenPort uint16
}

// PeerConfig holds a single WireGuard [Peer] section, preserving both IPv4 and IPv6.
type PeerConfig struct {
	PublicKey           Key
	PresharedKey        *Key
	EndpointRaw         string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive uint16
}

// WireGuardConfig represents a parsed wg-quick style configuration file.
type WireGuardConfig struct {
	Interface InterfaceConfig
	Peers     []PeerConfig
}

// LoadWireGuardFile loads and parses a WireGuard INI configuration from disk.
func LoadWireGuardFile(path string) (*WireGuardConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()
	return ParseWireGuardINI(f)
}

// ParseWireGuardINI parses a wg-quick style WireGuard configuration from r.
func ParseWireGuardINI(r io.Reader) (*WireGuardConfig, error) {
	cfg := &WireGuardConfig{
		Interface: InterfaceConfig{
			MTU: DefaultMTU,
		},
	}

	const (
		secNone = iota
		secInterface
		secPeer
	)
	section := secNone
	sawInterface := false
	var currentPeer *PeerConfig

	flushPeer := func() {
		if currentPeer != nil {
			cfg.Peers = append(cfg.Peers, *currentPeer)
			currentPeer = nil
		}
	}

	scanner := bufio.NewScanner(r)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := stripComment(scanner.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				flushPeer()
				if sawInterface {
					return nil, fmt.Errorf("line %d: duplicate [Interface] section", lineNum)
				}
				sawInterface = true
				section = secInterface
			case "peer":
				flushPeer()
				currentPeer = &PeerConfig{}
				section = secPeer
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNum, name)
			}
			continue
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNum)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eqIdx]))
		val := strings.TrimSpace(line[eqIdx+1:])

		switch section {
		case secInterface:
			if err := parseInterfaceKV(&cfg.Interface, key, val); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
		case secPeer:
			if err := parsePeerKV(currentPeer, key, val); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
		default:
			return nil, fmt.Errorf("line %d: key %q outside of [Interface] or [Peer] section", lineNum, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	flushPeer()

	if !sawInterface {
		return nil, errors.New("missing [Interface] section")
	}
	if cfg.Interface.PrivateKey.IsZero() {
		return nil, errors.New("missing Interface PrivateKey")
	}
	if len(cfg.Interface.Addresses) == 0 {
		return nil, errors.New("missing Interface Address")
	}
	if len(cfg.Peers) == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	for i, p := range cfg.Peers {
		if p.PublicKey.IsZero() {
			return nil, fmt.Errorf("peer %d: missing PublicKey", i)
		}
	}
	return cfg, nil
}

func stripComment(line string) string {
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func splitCSV(val string) []string {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseInterfaceKV(iface *InterfaceConfig, key, val string) error {
	switch key {
	case "privatekey":
		k, err := ParseKeyBase64(val)
		if err != nil {
			return fmt.Errorf("PrivateKey: %w", err)
		}
		iface.PrivateKey = k
	case "address":
		for _, item := range splitCSV(val) {
			pfx, err := parseAddrOrPrefix(item)
			if err != nil {
				return fmt.Errorf("Address %q: %w", item, err)
			}
			iface.Addresses = append(iface.Addresses, pfx)
		}
	case "dns":
		for _, item := range splitCSV(val) {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return fmt.Errorf("DNS %q: %w", item, err)
			}
			iface.DNS = append(iface.DNS, addr.Unmap())
		}
	case "mtu":
		mtu, err := strconv.Atoi(val)
		if err != nil || mtu < 576 || mtu > 65535 {
			return fmt.Errorf("invalid MTU %q", val)
		}
		iface.MTU = mtu
	case "listenport":
		p, err := strconv.ParseUint(val, 10, 16)
		if err != nil {
			return fmt.Errorf("invalid ListenPort %q", val)
		}
		iface.ListenPort = uint16(p)
	default:
		// Ignore wg-quick desktop/hook keys such as Table, PreUp, PostUp, etc.
	}
	return nil
}

func parsePeerKV(peer *PeerConfig, key, val string) error {
	switch key {
	case "publickey":
		k, err := ParseKeyBase64(val)
		if err != nil {
			return fmt.Errorf("PublicKey: %w", err)
		}
		peer.PublicKey = k
	case "presharedkey":
		k, err := ParseKeyBase64(val)
		if err != nil {
			return fmt.Errorf("PresharedKey: %w", err)
		}
		peer.PresharedKey = &k
	case "endpoint":
		if val == "" {
			return errors.New("empty Endpoint")
		}
		peer.EndpointRaw = val
	case "allowedips":
		for _, item := range splitCSV(val) {
			pfx, err := parseAddrOrPrefix(item)
			if err != nil {
				return fmt.Errorf("AllowedIPs %q: %w", item, err)
			}
			peer.AllowedIPs = append(peer.AllowedIPs, pfx)
		}
	case "persistentkeepalive":
		n, err := strconv.ParseUint(val, 10, 16)
		if err != nil {
			return fmt.Errorf("invalid PersistentKeepalive %q", val)
		}
		peer.PersistentKeepalive = uint16(n)
	default:
	}
	return nil
}

func parseAddrOrPrefix(s string) (netip.Prefix, error) {
	if strings.ContainsRune(s, '/') {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := pfx.Addr().Unmap()
		return netip.PrefixFrom(addr, pfx.Bits()), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ActiveAddresses returns local interface addresses filtered by IPv6Policy.
func (c *WireGuardConfig) ActiveAddresses(policy IPv6Policy) []netip.Addr {
	out := make([]netip.Addr, 0, len(c.Interface.Addresses))
	for _, pfx := range c.Interface.Addresses {
		addr := pfx.Addr()
		if addr.Is6() && policy != IPv6Tunnel {
			continue
		}
		out = append(out, addr)
	}
	return out
}

// ActiveDNS returns DNS server addresses filtered by IPv6Policy.
func (c *WireGuardConfig) ActiveDNS(policy IPv6Policy) []netip.Addr {
	out := make([]netip.Addr, 0, len(c.Interface.DNS))
	for _, addr := range c.Interface.DNS {
		if addr.Is6() && policy != IPv6Tunnel {
			continue
		}
		out = append(out, addr)
	}
	return out
}

// ActiveAllowedIPs returns all peer AllowedIPs filtered by IPv6Policy.
func (c *WireGuardConfig) ActiveAllowedIPs(policy IPv6Policy) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.Peers {
		for _, pfx := range p.AllowedIPs {
			if pfx.Addr().Is6() && policy != IPv6Tunnel {
				continue
			}
			out = append(out, pfx)
		}
	}
	return out
}

// AllowsDestination reports whether addr is covered by any active peer AllowedIPs prefix.
func (c *WireGuardConfig) AllowsDestination(addr netip.Addr, policy IPv6Policy) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.Is6() && policy != IPv6Tunnel {
		return false
	}
	for _, p := range c.Peers {
		for _, pfx := range p.AllowedIPs {
			if pfx.Addr().Is6() && policy != IPv6Tunnel {
				continue
			}
			if pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}
// resolvedEndpoints maps peer index to its resolved IP:port endpoint.
func (c *WireGuardConfig) BuildUAPI(resolvedEndpoints map[int]netip.AddrPort, policy IPv6Policy) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.Interface.PrivateKey.Hex())
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.Interface.ListenPort)
	}

	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey.Hex())
		}
		if ep, ok := resolvedEndpoints[i]; ok && ep.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", ep.String())
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		allowedCount := 0
		for _, pfx := range p.AllowedIPs {
			if pfx.Addr().Is6() && policy != IPv6Tunnel {
				continue
			}
			fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
			allowedCount++
		}
		if len(p.AllowedIPs) > 0 && allowedCount == 0 {
			return "", fmt.Errorf("peer %d: no AllowedIPs active under IPv6 policy %q", i, policy)
		}
	}
	return b.String(), nil
}
