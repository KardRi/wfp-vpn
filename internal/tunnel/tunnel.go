// File: internal/tunnel/tunnel.go
// Purpose: Manages the loop-free userspace WireGuard netstack Tunnel for HTTPS self-tests
// alongside shared endpoint resolution and peer telemetry inspection helpers.

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/netif"
)

// Options configures how the userspace WireGuard tunnel starts.
type Options struct {
	Config         *config.WireGuardConfig
	IPv6Policy     config.IPv6Policy
	PinPhysicalNIC bool
	LogLevel       int
}

// PeerStats captures runtime statistics for a single WireGuard peer.
type PeerStats struct {
	PublicKeyHex     string
	Endpoint         string
	LastHandshakeSec int64
	RxBytes          uint64
	TxBytes          uint64
}

// TunnelStats captures device-level and per-peer WireGuard runtime statistics.
type TunnelStats struct {
	ListenPort uint16
	Peers      []PeerStats
}

// Tunnel wraps a loop-free userspace WireGuard device backed by gVisor netstack.
type Tunnel struct {
	tunDev     tun.Device
	tnet       *netstack.Net
	dev        *device.Device
	bind       conn.Bind
	physicalIf *netif.PhysicalInterface
	policy     config.IPv6Policy
	closeOnce  sync.Once
}

// Start initializes and brings up the userspace WireGuard tunnel.
func Start(ctx context.Context, opts Options) (*Tunnel, error) {
	if opts.Config == nil {
		return nil, errors.New("tunnel options: Config is nil")
	}
	policy := opts.IPv6Policy
	if policy == "" {
		policy = config.IPv6Block
	}

	activeAddrs := opts.Config.ActiveAddresses(policy)
	if len(activeAddrs) == 0 {
		return nil, fmt.Errorf("no active interface addresses under IPv6 policy %q", policy)
	}
	activeDNS := opts.Config.ActiveDNS(policy)

	resolvedEps, physIf4, physIf6, err := resolveAndDiscoverPhysical(ctx, opts.Config, policy, opts.PinPhysicalNIC)
	if err != nil {
		return nil, err
	}

	mtu := opts.Config.Interface.MTU
	if mtu <= 0 {
		mtu = config.DefaultMTU
	}

	tunDev, tnet, err := netstack.CreateNetTUN(activeAddrs, activeDNS, mtu)
	if err != nil {
		return nil, fmt.Errorf("CreateNetTUN: %w", err)
	}

	dev, bind, primaryPhys, err := startWireGuardDevice(
		tunDev, opts.Config, resolvedEps, policy, physIf4, physIf6, opts.PinPhysicalNIC, opts.LogLevel,
	)
	if err != nil {
		return nil, err
	}

	return &Tunnel{
		tunDev:     tunDev,
		tnet:       tnet,
		dev:        dev,
		bind:       bind,
		physicalIf: primaryPhys,
		policy:     policy,
	}, nil
}

func resolveAndDiscoverPhysical(
	ctx context.Context,
	cfg *config.WireGuardConfig,
	policy config.IPv6Policy,
	pinPhysical bool,
) (map[int]netip.AddrPort, *netif.PhysicalInterface, *netif.PhysicalInterface, error) {
	resolvedEps := make(map[int]netip.AddrPort, len(cfg.Peers))
	var firstNonLoopbackV4, firstNonLoopbackV6 netip.Addr
	preferV4 := policy != config.IPv6Tunnel

	for i, p := range cfg.Peers {
		if p.EndpointRaw == "" {
			continue
		}
		ep, err := netif.ResolveEndpoint(ctx, p.EndpointRaw, preferV4)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("peer %d: %w", i, err)
		}
		resolvedEps[i] = ep
		addr := ep.Addr()
		if !addr.IsLoopback() {
			if addr.Is4() && !firstNonLoopbackV4.IsValid() {
				firstNonLoopbackV4 = addr
			} else if addr.Is6() && !firstNonLoopbackV6.IsValid() {
				firstNonLoopbackV6 = addr
			}
		}
	}

	var physIf4, physIf6 *netif.PhysicalInterface
	if pinPhysical {
		if firstNonLoopbackV4.IsValid() {
			iface, err := netif.BestInterfaceForAddr(firstNonLoopbackV4)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("discover physical NIC for %s: %w", firstNonLoopbackV4, err)
			}
			physIf4 = iface
		}
		if policy == config.IPv6Tunnel && firstNonLoopbackV6.IsValid() {
			iface, err := netif.BestInterfaceForAddr(firstNonLoopbackV6)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("discover physical IPv6 NIC for %s: %w", firstNonLoopbackV6, err)
			}
			physIf6 = iface
		}
	}
	return resolvedEps, physIf4, physIf6, nil
}

func startWireGuardDevice(
	tunDev tun.Device,
	cfg *config.WireGuardConfig,
	resolvedEps map[int]netip.AddrPort,
	policy config.IPv6Policy,
	physIf4 *netif.PhysicalInterface,
	physIf6 *netif.PhysicalInterface,
	pinPhysical bool,
	logLevel int,
) (*device.Device, conn.Bind, *netif.PhysicalInterface, error) {
	if logLevel == 0 {
		logLevel = device.LogLevelError
	}

	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tunDev, bind, device.NewLogger(logLevel, "wg: "))

	cleanup := func() {
		dev.Close()
	}

	uapi, err := cfg.BuildUAPI(resolvedEps, policy)
	if err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("BuildUAPI: %w", err)
	}
	if err := dev.IpcSet(uapi); err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("device Up: %w", err)
	}

	var primaryPhys *netif.PhysicalInterface
	if pinPhysical && (physIf4 != nil || physIf6 != nil) {
		var idx4, idx6 uint32
		if physIf4 != nil {
			idx4 = physIf4.Index
			primaryPhys = physIf4
		}
		if physIf6 != nil {
			idx6 = physIf6.Index
			if primaryPhys == nil {
				primaryPhys = physIf6
			}
		}
		if err := netif.ApplyWireGuardBindInterface(bind, idx4, idx6, policy == config.IPv6Block); err != nil {
			cleanup()
			return nil, nil, nil, fmt.Errorf("pin physical interface: %w", err)
		}
	}
	return dev, bind, primaryPhys, nil
}

// DialContext dials an address inside the WireGuard netstack tunnel.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.tnet.DialContext(ctx, network, address)
}

// ListenTCP opens a TCP listener inside the WireGuard netstack tunnel.
func (t *Tunnel) ListenTCP(addr *net.TCPAddr) (net.Listener, error) {
	return t.tnet.ListenTCP(addr)
}

// HTTPClient returns an *http.Client whose connections traverse only the WireGuard tunnel.
func (t *Tunnel) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: t.DialContext,
		},
	}
}

// PhysicalInterface returns the physical interface pinned for outer WireGuard UDP, or nil if unpinned.
func (t *Tunnel) PhysicalInterface() *netif.PhysicalInterface {
	return t.physicalIf
}

// Stats parses dev.IpcGet() and returns current listen port and per-peer counters.
func (t *Tunnel) Stats() (TunnelStats, error) {
	return parseDeviceStats(t.dev)
}

func parseDeviceStats(dev *device.Device) (TunnelStats, error) {
	raw, err := dev.IpcGet()
	if err != nil {
		return TunnelStats{}, fmt.Errorf("IpcGet: %w", err)
	}
	var stats TunnelStats
	var cur *PeerStats

	flushPeer := func() {
		if cur != nil {
			stats.Peers = append(stats.Peers, *cur)
			cur = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k, v := line[:eq], line[eq+1:]
		switch k {
		case "listen_port":
			if p, err := strconv.ParseUint(v, 10, 16); err == nil {
				stats.ListenPort = uint16(p)
			}
		case "public_key":
			flushPeer()
			cur = &PeerStats{PublicKeyHex: v}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			if cur != nil {
				cur.LastHandshakeSec, _ = strconv.ParseInt(v, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flushPeer()
	return stats, nil
}

// Close shuts down the WireGuard device and underlying virtual TUN.
// Safe to call multiple times; Device.Close closes tunDev internally.
func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		if t.dev != nil {
			t.dev.Close()
			return
		}
		if t.tunDev != nil {
			_ = t.tunDev.Close()
		}
	})
	return nil
}
