// File: internal/tunnel/raw_tunnel.go
// Purpose: Wraps a wireguard-go device over ChannelTUN for raw L3 packet injection and
// physical-interface roaming rebinding in Mode A and Mode B.

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/netif"
)

// RawOptions configures a packet-level RawTunnel for Mode A (Wintun) or Mode B (WinDivert).
type RawOptions struct {
	Config         *config.WireGuardConfig
	IPv6Policy     config.IPv6Policy
	PinPhysicalNIC bool
	LogLevel       int
	OnInbound      func([]byte)
}

// RawTunnel runs wireguard-go over ChannelTUN, exposing raw L3 packet injection/reception.
type RawTunnel struct {
	chanTUN     *ChannelTUN
	dev         *device.Device
	bind        conn.Bind
	policy      config.IPv6Policy
	resolvedEps map[int]netip.AddrPort

	mu         sync.RWMutex
	physicalIf *netif.PhysicalInterface
	closeOnce  sync.Once
}

// StartRaw initializes and starts a packet-level WireGuard tunnel.
func StartRaw(ctx context.Context, opts RawOptions) (*RawTunnel, error) {
	if opts.Config == nil {
		return nil, errors.New("raw tunnel options: Config is nil")
	}
	policy := opts.IPv6Policy
	if policy == "" {
		policy = config.IPv6Block
	}

	resolvedEps, physIf4, physIf6, err := resolveAndDiscoverPhysical(ctx, opts.Config, policy, opts.PinPhysicalNIC)
	if err != nil {
		return nil, err
	}

	mtu := opts.Config.Interface.MTU
	if mtu <= 0 {
		mtu = config.DefaultMTU
	}

	chanTUN := NewChannelTUN(mtu, opts.OnInbound)
	dev, bind, primaryPhys, err := startWireGuardDevice(
		chanTUN, opts.Config, resolvedEps, policy, physIf4, physIf6, opts.PinPhysicalNIC, opts.LogLevel,
	)
	if err != nil {
		return nil, err
	}

	return &RawTunnel{
		chanTUN:     chanTUN,
		dev:         dev,
		bind:        bind,
		policy:      policy,
		resolvedEps: resolvedEps,
		physicalIf:  primaryPhys,
	}, nil
}

// SetOnInbound sets or replaces the decrypted inbound packet callback.
func (rt *RawTunnel) SetOnInbound(fn func([]byte)) {
	rt.chanTUN.SetOnInbound(fn)
}

// InjectOutbound encrypts and transmits an IP packet through WireGuard.
func (rt *RawTunnel) InjectOutbound(pkt []byte) error {
	return rt.chanTUN.InjectOutbound(pkt)
}

// Stats returns the current WireGuard device listen port and per-peer stats.
func (rt *RawTunnel) Stats() (TunnelStats, error) {
	return parseDeviceStats(rt.dev)
}

// ListenPort returns the active WireGuard UDP listen port.
func (rt *RawTunnel) ListenPort() uint16 {
	st, err := rt.Stats()
	if err != nil {
		return 0
	}
	return st.ListenPort
}

// PhysicalInterface returns the physical egress interface pinned for outer UDP, or nil.
func (rt *RawTunnel) PhysicalInterface() *netif.PhysicalInterface {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.physicalIf
}

// RebindPhysicalInterface re-pins the WireGuard UDP sockets to new physical interface indices
// (used when Windows switches between Wi-Fi and Ethernet).
func (rt *RawTunnel) RebindPhysicalInterface(ifIndex4, ifIndex6 uint32, newPrimary *netif.PhysicalInterface) error {
	if err := netif.ApplyWireGuardBindInterface(rt.bind, ifIndex4, ifIndex6, rt.policy == config.IPv6Block); err != nil {
		return fmt.Errorf("rebind wireguard bind: %w", err)
	}
	if newPrimary != nil {
		rt.mu.Lock()
		rt.physicalIf = newPrimary
		rt.mu.Unlock()
	}
	return nil
}

// ResolvedEndpoints returns a copy of resolved peer endpoints.
func (rt *RawTunnel) ResolvedEndpoints() map[int]netip.AddrPort {
	out := make(map[int]netip.AddrPort, len(rt.resolvedEps))
	maps.Copy(out, rt.resolvedEps)
	return out
}

// Close shuts down the WireGuard device and underlying ChannelTUN.
func (rt *RawTunnel) Close() error {
	rt.closeOnce.Do(func() {
		if rt.dev != nil {
			rt.dev.Close()
			return
		}
		if rt.chanTUN != nil {
			_ = rt.chanTUN.Close()
		}
	})
	return nil
}
