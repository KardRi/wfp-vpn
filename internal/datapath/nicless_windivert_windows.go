//go:build windows

// File: internal/datapath/nicless_windivert_windows.go
// Purpose: Implements Mode B (NIC-Less) using WinDivert SOCKET/NETWORK interception,
// L3 NAT, AllowedIPs policy routing, TCP segmentation, and WFP IPv6 leak blocking.

package datapath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/tunnel"
	"github.com/local/wfp-vpn/internal/wfp"
)

// WinDivertConfig configures Mode B (NIC-Less via WinDivert + stateful L3 NAT).
type WinDivertConfig struct {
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

type sockKey struct {
	IsIPv6    bool
	Proto     uint8
	LocalAddr netip.Addr
	LocalPort uint16
}

// WinDivertBackend implements Backend without creating any virtual network adapter.
type WinDivertBackend struct {
	cfg WinDivertConfig
	nat *NATTable

	sockHandle windows.Handle
	netHandle  windows.Handle
	tunnelV4   netip.Addr
	tunnelV6   netip.Addr
	tunnelMTU  int
	allowedIPs []netip.Prefix

	sockMu  sync.RWMutex
	sockPID map[sockKey]uint32
	epToKey map[uint64]sockKey

	sendMu    sync.Mutex
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once

	TunneledPackets atomic.Uint64
	BypassedPackets atomic.Uint64
	DroppedPackets  atomic.Uint64
	DNSRedirected   atomic.Uint64

	loggedSockErrs atomic.Uint32
	loggedSendErrs atomic.Uint32
	loggedFirstOut atomic.Uint32
	loggedFirstIn  atomic.Uint32
}

var _ Backend = (*WinDivertBackend)(nil)

// NewWinDivertBackend creates a Mode B NIC-less WinDivert backend.
func NewWinDivertBackend(cfg WinDivertConfig) (*WinDivertBackend, error) {
	if cfg.Tunnel == nil {
		return nil, errors.New("WinDivertConfig: Tunnel is nil")
	}
	if cfg.WGConfig == nil {
		return nil, errors.New("WinDivertConfig: WGConfig is nil")
	}
	if cfg.Classifier == nil {
		return nil, errors.New("WinDivertConfig: Classifier is nil")
	}
	if cfg.IPv6Policy == "" {
		cfg.IPv6Policy = config.IPv6Block
	}
	if cfg.NonAllowedPolicy == "" {
		cfg.NonAllowedPolicy = config.NonAllowedDrop
	}

	var v4, v6 netip.Addr
	for _, pfx := range cfg.WGConfig.Interface.Addresses {
		if pfx.Addr().Is4() && !v4.IsValid() {
			v4 = pfx.Addr()
		} else if pfx.Addr().Is6() && !v6.IsValid() {
			v6 = pfx.Addr()
		}
	}
	if !v4.IsValid() && !v6.IsValid() {
		return nil, errors.New("WinDivertConfig: no local tunnel address configured")
	}
	mtu := cfg.WGConfig.Interface.MTU
	if mtu <= 0 {
		mtu = config.DefaultMTU
	}

	return &WinDivertBackend{
		cfg:        cfg,
		nat:        NewNATTable(),
		sockHandle: windows.InvalidHandle,
		netHandle:  windows.InvalidHandle,
		tunnelV4:   v4,
		tunnelV6:   v6,
		tunnelMTU:  mtu,
		allowedIPs: cfg.WGConfig.ActiveAllowedIPs(cfg.IPv6Policy),
		sockPID:    make(map[sockKey]uint32),
		epToKey:    make(map[uint64]sockKey),
		done:       make(chan struct{}),
	}, nil
}

func (b *WinDivertBackend) Name() string { return "windivert-nicless" }

func (b *WinDivertBackend) Stats() BackendStats {
	return BackendStats{
		TunneledPackets: b.TunneledPackets.Load(),
		BypassedPackets: b.BypassedPackets.Load(),
		DroppedPackets:  b.DroppedPackets.Load(),
		DNSRedirected:   b.DNSRedirected.Load(),
	}
}

func (b *WinDivertBackend) logf(format string, args ...any) {
	if b.cfg.Logf != nil {
		b.cfg.Logf(format, args...)
	}
}

// BuildWinDivertNetworkFilter returns a valid WinDivert NETWORK layer filter string
// for the given IPv6 policy and WireGuard outer UDP listen port.
func BuildWinDivertNetworkFilter(ipv6Policy config.IPv6Policy, wgPort uint16) string {
	base := "outbound and !loopback and !impostor and ip"
	if ipv6Policy == config.IPv6Tunnel {
		base = "outbound and !loopback and !impostor and (ip or ipv6)"
	}
	if wgPort > 0 {
		return fmt.Sprintf("(%s) and (!udp or udp.SrcPort != %d)", base, wgPort)
	}
	return base
}

// Start opens WinDivert SOCKET and NETWORK handles and begins per-app packet interception.
func (b *WinDivertBackend) Start(ctx context.Context) error {
	// 1. Open SOCKET sniff handle for real-time PID <-> local port tracking.
	sockH, err := winDivertOpen("true", winDivertLayerSocket, 0, winDivertFlagSniff|winDivertFlagRecvOnly)
	if err != nil {
		return err
	}
	b.sockHandle = sockH

	// 2. Build NETWORK filter excluding loopback and our own WireGuard outer UDP port.
	netFilter := BuildWinDivertNetworkFilter(b.cfg.IPv6Policy, b.cfg.Tunnel.ListenPort())

	netH, err := winDivertOpen(netFilter, winDivertLayerNetwork, 0, 0)
	if err != nil {
		_ = winDivertClose(b.sockHandle)
		b.sockHandle = windows.InvalidHandle
		return err
	}
	b.netHandle = netH

	// 3. Enforce IPv6 leak guard via dynamic WFP when running IPv4-only.
	if b.cfg.WFP != nil && b.cfg.IPv6Policy == config.IPv6Block {
		for _, path := range b.cfg.Classifier.TargetPaths() {
			if _, err := b.cfg.WFP.BlockApp(wfp.BlockAppOptions{
				ExePath:       path,
				BlockV4:       false,
				BlockV6:       true,
				AllowLoopback: true,
				Weight:        5,
			}); err != nil {
				b.logf("warn: WFP IPv6 BlockApp(%s): %v", path, err)
			}
		}
	}

	b.cfg.Tunnel.SetOnInbound(b.handleTunnelInbound)

	b.wg.Add(3)
	go b.socketLoop(ctx)
	go b.networkLoop(ctx)
	go b.gcLoop(ctx)

	b.logf("Mode B (WinDivert NIC-less) started: filter=%q tunnelV4=%s", netFilter, b.tunnelV4)
	return nil
}

func (b *WinDivertBackend) socketLoop(ctx context.Context) {
	defer b.wg.Done()
	var addr WinDivertAddress
	for {
		select {
		case <-b.done:
			return
		case <-ctx.Done():
			return
		default:
		}
		_, err := winDivertRecv(b.sockHandle, nil, &addr)
		if err != nil {
			select {
			case <-b.done:
				return
			default:
				if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_INVALID_HANDLE) {
					return
				}
				if b.loggedSockErrs.Add(1) <= 5 {
					b.logf("windivert socket Recv error: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}

		ev := addr.Event()
		sd := addr.SocketData()
		key := sockKey{
			IsIPv6:    sd.LocalAddr.Is6(),
			Proto:     sd.Protocol,
			LocalAddr: sd.LocalAddr,
			LocalPort: sd.LocalPort,
		}

		b.sockMu.Lock()
		switch ev {
		case winDivertEventSocketBind, winDivertEventSocketConnect, winDivertEventSocketAccept:
			if sd.LocalPort > 0 && sd.ProcessID > 0 {
				b.sockPID[key] = sd.ProcessID
				b.epToKey[sd.EndpointID] = key
			}
		case winDivertEventSocketClose:
			if prev, ok := b.epToKey[sd.EndpointID]; ok {
				delete(b.sockPID, prev)
				delete(b.epToKey, sd.EndpointID)
			}
		}
		b.sockMu.Unlock()
	}
}

func (b *WinDivertBackend) lookupPID(key FlowKey) (uint32, bool) {
	b.sockMu.RLock()
	if pid, ok := b.sockPID[sockKey{
		IsIPv6:    key.IsIPv6,
		Proto:     key.Proto,
		LocalAddr: key.SrcAddr,
		LocalPort: key.SrcPort,
	}]; ok {
		b.sockMu.RUnlock()
		return pid, true
	}
	unspecified := netip.IPv4Unspecified()
	if key.IsIPv6 {
		unspecified = netip.IPv6Unspecified()
	}
	if pid, ok := b.sockPID[sockKey{
		IsIPv6:    key.IsIPv6,
		Proto:     key.Proto,
		LocalAddr: unspecified,
		LocalPort: key.SrcPort,
	}]; ok {
		b.sockMu.RUnlock()
		return pid, true
	}
	if !key.IsIPv6 {
		if pid, ok := b.sockPID[sockKey{
			IsIPv6:    true,
			Proto:     key.Proto,
			LocalAddr: netip.IPv6Unspecified(),
			LocalPort: key.SrcPort,
		}]; ok {
			b.sockMu.RUnlock()
			return pid, true
		}
	}
	b.sockMu.RUnlock()

	return b.cfg.Classifier.LookupPID(key)
}

func (b *WinDivertBackend) networkLoop(ctx context.Context) {
	defer b.wg.Done()
	buf := make([]byte, 65536)
	var addr WinDivertAddress

	for {
		select {
		case <-b.done:
			return
		case <-ctx.Done():
			return
		default:
		}
		n, err := winDivertRecv(b.netHandle, buf, &addr)
		if err != nil {
			select {
			case <-b.done:
				return
			default:
				if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_INVALID_HANDLE) {
					return
				}
				b.logf("windivert Recv error: %v", err)
				return
			}
		}

		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		b.handleOutboundPacket(pkt, addr)
	}
}

func (b *WinDivertBackend) handleOutboundPacket(pkt []byte, addr WinDivertAddress) {
	meta, err := ParseIPHeader(pkt)
	if err != nil {
		b.sendBypass(pkt, &addr)
		return
	}

	// Never intercept WireGuard outer UDP packets to any peer endpoint.
	for _, ep := range b.cfg.Tunnel.ResolvedEndpoints() {
		if meta.Key.Proto == ProtoUDP && meta.Key.DstAddr == ep.Addr() && meta.Key.DstPort == ep.Port() {
			b.sendBypass(pkt, &addr)
			return
		}
	}

	pid, ok := b.lookupPID(meta.Key)
	if !ok || !b.cfg.Classifier.MatchPID(pid) {
		b.sendBypass(pkt, &addr)
		return
	}

	tunAddr := b.tunnelV4
	if meta.Key.IsIPv6 {
		if b.cfg.IPv6Policy != config.IPv6Tunnel {
			if b.cfg.IPv6Policy == config.IPv6Block {
				b.DroppedPackets.Add(1)
				return
			}
			b.sendBypass(pkt, &addr)
			return
		}
		if !b.tunnelV6.IsValid() {
			b.DroppedPackets.Add(1)
			return
		}
		tunAddr = b.tunnelV6
	}
	if !tunAddr.IsValid() {
		b.DroppedPackets.Add(1)
		return
	}

	action, doDNSRedirect := decideTargetPacket(meta.Key, b.allowedIPs, b.cfg.NonAllowedPolicy, b.cfg.DNSRedirect, b.cfg.TunnelDNS)
	switch action {
	case routeBypass:
		b.sendBypass(pkt, &addr)
		return
	case routeDrop:
		b.DroppedPackets.Add(1)
		return
	}

	var overrideDst netip.Addr
	if doDNSRedirect {
		overrideDst = b.cfg.TunnelDNS
		b.DNSRedirected.Add(1)
	}

	ifIdx, subIfIdx := addr.NetworkIfIdx()
	if ifIdx == 0 {
		if phys := b.cfg.Tunnel.PhysicalInterface(); phys != nil {
			ifIdx = phys.Index
		}
	}
	if !b.nat.Outbound(pkt, ifIdx, subIfIdx, tunAddr, overrideDst, b.tunnelMTU) {
		b.DroppedPackets.Add(1)
		return
	}

	segs := SegmentOversizedTCP(pkt, b.tunnelMTU)
	if b.loggedFirstOut.Add(1) == 1 {
		b.logf("Mode B first outbound tunneled: pid=%d proto=%d %s:%d->%s:%d len=%d segs=%d ifIdx=%d subIfIdx=%d",
			pid, meta.Key.Proto, meta.Key.SrcAddr, meta.Key.SrcPort, meta.Key.DstAddr, meta.Key.DstPort, len(pkt), len(segs), ifIdx, subIfIdx)
	}

	for _, seg := range segs {
		// Recalculate checksums before WireGuard encapsulation (NIC offload/segmentation may leave stale csums).
		winDivertCalcChecksums(seg, nil)

		b.TunneledPackets.Add(1)
		if err := b.cfg.Tunnel.InjectOutbound(seg); err != nil {
			b.DroppedPackets.Add(1)
			if b.loggedSendErrs.Add(1) <= 5 {
				b.logf("Mode B InjectOutbound error: %v", err)
			}
		}
	}
}

func (b *WinDivertBackend) sendBypass(pkt []byte, addr *WinDivertAddress) {
	b.BypassedPackets.Add(1)
	b.sendMu.Lock()
	err := winDivertSend(b.netHandle, pkt, addr)
	b.sendMu.Unlock()
	if err != nil {
		b.DroppedPackets.Add(1)
		if b.loggedSendErrs.Add(1) <= 5 {
			ifIdx, subIfIdx := addr.NetworkIfIdx()
			b.logf("Mode B winDivertSend(bypass) error: len=%d ifIdx=%d subIfIdx=%d err=%v", len(pkt), ifIdx, subIfIdx, err)
		}
	}
}

func (b *WinDivertBackend) handleTunnelInbound(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	select {
	case <-b.done:
		return
	default:
	}

	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	ifIdx, subIfIdx, ok := b.nat.Inbound(cp, b.tunnelMTU)
	if !ok {
		return
	}

	var addr WinDivertAddress
	addr.SetLayer(winDivertLayerNetwork)
	addr.SetEvent(winDivertEventNetworkPacket)
	addr.SetOutbound(false)
	addr.SetIPv6(cp[0]>>4 == 6)
	addr.SetNetworkIfIdx(ifIdx, subIfIdx)

	winDivertCalcChecksums(cp, &addr)

	b.sendMu.Lock()
	err := winDivertSend(b.netHandle, cp, &addr)
	b.sendMu.Unlock()
	if b.loggedFirstIn.Add(1) == 1 {
		b.logf("Mode B first inbound reinject: len=%d ifIdx=%d subIfIdx=%d err=%v", len(cp), ifIdx, subIfIdx, err)
	}
	if err != nil {
		b.DroppedPackets.Add(1)
		if b.loggedSendErrs.Add(1) <= 5 {
			b.logf("Mode B winDivertSend(inbound) error: len=%d ifIdx=%d subIfIdx=%d err=%v", len(cp), ifIdx, subIfIdx, err)
		}
	}
}

func (b *WinDivertBackend) gcLoop(ctx context.Context) {
	defer b.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.nat.Prune(5 * time.Minute)
		}
	}
}

// Close shuts down and closes both WinDivert handles cleanly.
func (b *WinDivertBackend) Close() error {
	b.closeOnce.Do(func() {
		close(b.done)
		_ = winDivertShutdown(b.sockHandle, winDivertShutdownBoth)
		_ = winDivertShutdown(b.netHandle, winDivertShutdownBoth)
		_ = winDivertClose(b.sockHandle)
		_ = winDivertClose(b.netHandle)
		b.sockHandle = windows.InvalidHandle
		b.netHandle = windows.InvalidHandle
		b.wg.Wait()
	})
	return nil
}
