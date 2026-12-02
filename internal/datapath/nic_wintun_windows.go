//go:build windows

// File: internal/datapath/nic_wintun_windows.go
// Purpose: Implements Mode A (Virtual NIC) using pre-signed Wintun, split default routes,
// WFP AllowedInterfaceLUID leak guards, DNS redirect, and DirectBypassStack.

package datapath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/netif"
	"github.com/local/wfp-vpn/internal/tunnel"
	"github.com/local/wfp-vpn/internal/wfp"
)

// WintunConfig configures Mode A (Virtual NIC via Wintun + DirectBypassStack).
type WintunConfig struct {
	AdapterName      string
	Tunnel           *tunnel.RawTunnel
	WGConfig         *config.WireGuardConfig
	IPv6Policy       config.IPv6Policy
	NonAllowedPolicy config.NonAllowedPolicy
	Classifier       ProcessClassifier
	WFP              *wfp.Manager
	DNSRedirect      bool
	TunnelDNS        netip.Addr
	Logf             func(string, ...any)
}

// WintunBackend implements Backend using a pre-signed Wintun virtual adapter.
type WintunBackend struct {
	cfg        WintunConfig
	allowedIPs []netip.Prefix

	adapter     *wintun.Adapter
	session     wintun.Session
	sessionUp   bool
	adapterLUID uint64
	readEvent   windows.Handle
	bypass      *DirectBypassStack
	routes      []*netif.MibIPForwardRow2

	dnsMu  sync.Mutex
	dnsMap map[uint16]netip.Addr // client UDP src port -> original DNS dst addr

	writeMu   sync.Mutex
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once

	TunneledPackets atomic.Uint64
	BypassedPackets atomic.Uint64
	DroppedPackets  atomic.Uint64
	DNSRedirected   atomic.Uint64
}

var _ Backend = (*WintunBackend)(nil)

// NewWintunBackend creates a Mode A Wintun backend.
func NewWintunBackend(cfg WintunConfig) (*WintunBackend, error) {
	if cfg.Tunnel == nil {
		return nil, errors.New("WintunConfig: Tunnel is nil")
	}
	if cfg.WGConfig == nil {
		return nil, errors.New("WintunConfig: WGConfig is nil")
	}
	if cfg.Classifier == nil {
		return nil, errors.New("WintunConfig: Classifier is nil")
	}
	if cfg.AdapterName == "" {
		cfg.AdapterName = "WfpVPN"
	}
	if cfg.IPv6Policy == "" {
		cfg.IPv6Policy = config.IPv6Block
	}
	if cfg.NonAllowedPolicy == "" {
		cfg.NonAllowedPolicy = config.NonAllowedDrop
	}
	return &WintunBackend{
		cfg:        cfg,
		allowedIPs: cfg.WGConfig.ActiveAllowedIPs(cfg.IPv6Policy),
		dnsMap:     make(map[uint16]netip.Addr),
		done:       make(chan struct{}),
	}, nil
}

func (b *WintunBackend) Name() string { return "wintun" }

func (b *WintunBackend) Stats() BackendStats {
	return BackendStats{
		TunneledPackets: b.TunneledPackets.Load(),
		BypassedPackets: b.BypassedPackets.Load(),
		DroppedPackets:  b.DroppedPackets.Load(),
		DNSRedirected:   b.DNSRedirected.Load(),
	}
}

func (b *WintunBackend) logf(format string, args ...any) {
	if b.cfg.Logf != nil {
		b.cfg.Logf(format, args...)
	}
}

// AdapterLUID returns the Wintun adapter's 64-bit NET_LUID.
func (b *WintunBackend) AdapterLUID() uint64 {
	return b.adapterLUID
}

// SetPhysicalInterfaces updates the bypass stack's pinned physical NIC on roaming.
func (b *WintunBackend) SetPhysicalInterfaces(ifIndex4, ifIndex6 uint32) {
	if b.bypass != nil {
		b.bypass.SetPhysicalInterfaces(ifIndex4, ifIndex6)
	}
}

// Start creates the Wintun adapter, configures IPs/routes/WFP guard, and begins packet forwarding.
func (b *WintunBackend) Start(ctx context.Context) error {
	adapter, err := wintun.CreateAdapter(b.cfg.AdapterName, "WireGuard", nil)
	if err != nil {
		return fmt.Errorf("wintun.CreateAdapter(%q): %w", b.cfg.AdapterName, err)
	}
	b.adapter = adapter
	b.adapterLUID = adapter.LUID()

	const ringCapacity = 0x400000 // 4 MiB
	session, err := adapter.StartSession(ringCapacity)
	if err != nil {
		_ = adapter.Close()
		b.adapter = nil
		return fmt.Errorf("wintun.StartSession: %w", err)
	}
	b.session = session
	b.sessionUp = true
	b.readEvent = session.ReadWaitEvent()

	mtu := uint32(b.cfg.WGConfig.Interface.MTU)
	if mtu == 0 {
		mtu = config.DefaultMTU
	}

	// Assign tunnel IP prefixes and configure MTU/metric.
	hasV4, hasV6 := false, false
	for _, pfx := range b.cfg.WGConfig.Interface.Addresses {
		if pfx.Addr().Is6() && b.cfg.IPv6Policy != config.IPv6Tunnel {
			continue
		}
		if err := netif.AddInterfaceAddress(b.adapterLUID, pfx); err != nil {
			_ = b.Close()
			return err
		}
		if pfx.Addr().Is4() {
			hasV4 = true
		} else if pfx.Addr().Is6() {
			hasV6 = true
		}
	}
	if hasV4 {
		if err := netif.SetInterfaceMTUAndMetric(b.adapterLUID, false, mtu, 5); err != nil {
			b.logf("warn: SetInterfaceMTUAndMetric(v4): %v", err)
		}
		for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			row, err := netif.AddRoute(b.adapterLUID, netip.MustParsePrefix(cidr), netip.Addr{}, 5)
			if err != nil {
				_ = b.Close()
				return err
			}
			b.routes = append(b.routes, row)
		}
	}
	if hasV6 {
		if err := netif.SetInterfaceMTUAndMetric(b.adapterLUID, true, mtu, 5); err != nil {
			b.logf("warn: SetInterfaceMTUAndMetric(v6): %v", err)
		}
		for _, cidr := range []string{"::/1", "8000::/1"} {
			row, err := netif.AddRoute(b.adapterLUID, netip.MustParsePrefix(cidr), netip.Addr{}, 5)
			if err != nil {
				_ = b.Close()
				return err
			}
			b.routes = append(b.routes, row)
		}
	}

	// Install user-mode WFP leak guard so target apps can only leave via the Wintun adapter.
	if b.cfg.WFP != nil {
		if selfExe, err := os.Executable(); err == nil {
			if _, err := b.cfg.WFP.PermitApp(selfExe, 15); err != nil {
				b.logf("warn: WFP PermitApp(self): %v", err)
			}
		}
		for _, path := range b.cfg.Classifier.TargetPaths() {
			if _, err := b.cfg.WFP.BlockApp(wfp.BlockAppOptions{
				ExePath:              path,
				BlockV4:              true,
				BlockV6:              b.cfg.IPv6Policy == config.IPv6Block,
				AllowLoopback:        true,
				AllowedInterfaceLUID: b.adapterLUID,
				Weight:               5,
			}); err != nil {
				b.logf("warn: WFP BlockApp(%s): %v", path, err)
			}
		}
	}

	var physIdx4, physIdx6 uint32
	if phys := b.cfg.Tunnel.PhysicalInterface(); phys != nil {
		physIdx4 = phys.Index
		if b.cfg.IPv6Policy == config.IPv6Tunnel {
			physIdx6 = phys.Index
		}
	}

	bypass, err := NewDirectBypassStack(int(mtu), physIdx4, physIdx6, b.writeToWintun)
	if err != nil {
		_ = b.Close()
		return err
	}
	b.bypass = bypass

	b.cfg.Tunnel.SetOnInbound(b.handleTunnelInbound)

	b.wg.Add(1)
	go b.readLoop(ctx)

	b.logf("Mode A (Wintun) started: adapter=%q luid=0x%x routes=%d", b.cfg.AdapterName, b.adapterLUID, len(b.routes))
	return nil
}

func (b *WintunBackend) writeToWintun(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	select {
	case <-b.done:
		return
	default:
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if !b.sessionUp {
		return
	}
	out, err := b.session.AllocateSendPacket(len(pkt))
	if err != nil {
		b.DroppedPackets.Add(1)
		return
	}
	copy(out, pkt)
	b.session.SendPacket(out)
}

func (b *WintunBackend) handleTunnelInbound(pkt []byte) {
	if b.cfg.DNSRedirect && b.cfg.TunnelDNS.IsValid() {
		if meta, err := ParseIPHeader(pkt); err == nil && meta.Key.Proto == ProtoUDP && meta.Key.SrcPort == 53 && meta.Key.SrcAddr == b.cfg.TunnelDNS {
			b.dnsMu.Lock()
			origDNS, ok := b.dnsMap[meta.Key.DstPort]
			b.dnsMu.Unlock()
			if ok && !meta.Key.IsIPv6 && origDNS.Is4() {
				cp := make([]byte, len(pkt))
				copy(cp, pkt)
				if RewriteIPv4SrcAndChecksums(cp, origDNS) {
					b.writeToWintun(cp)
					return
				}
			}
		}
	}
	b.writeToWintun(pkt)
}

func (b *WintunBackend) readLoop(ctx context.Context) {
	defer b.wg.Done()
	for {
		select {
		case <-b.done:
			return
		case <-ctx.Done():
			return
		default:
		}

		pkt, err := b.session.ReceivePacket()
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				_, _ = windows.WaitForSingleObject(b.readEvent, 100)
				continue
			}
			select {
			case <-b.done:
				return
			default:
				b.logf("wintun ReceivePacket error: %v", err)
				return
			}
		}

		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		b.session.ReleaseReceivePacket(pkt)

		b.dispatchOutboundPacket(cp)
	}
}

func (b *WintunBackend) dispatchOutboundPacket(pkt []byte) {
	meta, err := ParseIPHeader(pkt)
	if err != nil {
		b.DroppedPackets.Add(1)
		return
	}

	// If IPv6 is not enabled for tunneling, drop non-v4 packets cleanly.
	if meta.Key.IsIPv6 && b.cfg.IPv6Policy != config.IPv6Tunnel {
		if b.cfg.IPv6Policy == config.IPv6Block {
			b.DroppedPackets.Add(1)
			return
		}
		b.BypassedPackets.Add(1)
		b.bypass.InjectOutbound(pkt)
		return
	}

	pid, ok := b.cfg.Classifier.LookupPID(meta.Key)
	if ok && b.cfg.Classifier.MatchPID(pid) {
		action, doDNSRedirect := decideTargetPacket(meta.Key, b.allowedIPs, b.cfg.NonAllowedPolicy, b.cfg.DNSRedirect, b.cfg.TunnelDNS)
		switch action {
		case routeBypass:
			b.BypassedPackets.Add(1)
			b.bypass.InjectOutbound(pkt)
			return
		case routeDrop:
			b.DroppedPackets.Add(1)
			return
		}
		if doDNSRedirect {
			b.dnsMu.Lock()
			b.dnsMap[meta.Key.SrcPort] = meta.Key.DstAddr
			b.dnsMu.Unlock()
			if RewriteIPv4DstAndChecksums(pkt, b.cfg.TunnelDNS) {
				b.DNSRedirected.Add(1)
			}
		}
		b.TunneledPackets.Add(1)
		if err := b.cfg.Tunnel.InjectOutbound(pkt); err != nil {
			b.DroppedPackets.Add(1)
		}
		return
	}

	b.BypassedPackets.Add(1)
	b.bypass.InjectOutbound(pkt)
}

// Close tears down routes, WFP-linked bypass stack, and the Wintun adapter cleanly.
func (b *WintunBackend) Close() error {
	b.closeOnce.Do(func() {
		close(b.done)
		if b.readEvent != 0 {
			_ = windows.SetEvent(b.readEvent)
		}
		b.wg.Wait()

		b.writeMu.Lock()
		if b.sessionUp {
			b.session.End()
			b.sessionUp = false
		}
		b.writeMu.Unlock()

		for _, r := range b.routes {
			_ = netif.DeleteRoute(r)
		}
		b.routes = nil

		if b.bypass != nil {
			_ = b.bypass.Close()
		}
		if b.adapter != nil {
			_ = b.adapter.Close()
			b.adapter = nil
		}
	})
	return nil
}
