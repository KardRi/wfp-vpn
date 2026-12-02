//go:build windows

// File: internal/engine/engine.go
// Purpose: Orchestrates WireGuard tunnel startup/shutdown, WFP leak-guard session,
// Mode A/B backends, physical-NIC roaming detection, telemetry, and self-test execution.

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/local/wfp-vpn/internal/classifier"
	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/datapath"
	"github.com/local/wfp-vpn/internal/netif"
	"github.com/local/wfp-vpn/internal/tunnel"
	"github.com/local/wfp-vpn/internal/wfp"
)

// RunConfig describes the desired VPN session parameters.
type RunConfig struct {
	ConfigPath       string                  `json:"configPath"`
	ConfigText       string                  `json:"configText,omitempty"`
	Mode             config.Mode             `json:"mode"`
	IPv6Policy       config.IPv6Policy       `json:"ipv6Policy"`
	NonAllowedPolicy config.NonAllowedPolicy `json:"nonAllowedPolicy"`
	TargetApps       []string                `json:"targetApps"`
	MatchChildren    bool                    `json:"matchChildren"`
	DNSRedirect      bool                    `json:"dnsRedirect"`
	AdapterName      string                  `json:"adapterName,omitempty"`
	Verbose          bool                    `json:"verbose,omitempty"`
}

// StatusSnapshot is a thread-safe snapshot of the VPN engine state for CLI and GUI.
type StatusSnapshot struct {
	State            string                  `json:"state"`
	IsAdmin          bool                    `json:"isAdmin"`
	Mode             config.Mode             `json:"mode"`
	IPv6Policy       config.IPv6Policy       `json:"ipv6Policy"`
	NonAllowedPolicy config.NonAllowedPolicy `json:"nonAllowedPolicy"`
	TargetApps       []string                `json:"targetApps"`
	MatchChildren   bool                  `json:"matchChildren"`
	DNSRedirect     bool                  `json:"dnsRedirect"`
	PhysicalNIC     string                `json:"physicalNic"`
	PhysicalIfIndex uint32                `json:"physicalIfIndex"`
	ListenPort      uint16                `json:"listenPort"`
	Peers           []tunnel.PeerStats    `json:"peers"`
	PacketStats     datapath.BackendStats `json:"packetStats"`
	WFPFilterCount  int                   `json:"wfpFilterCount"`
	StartedAt       string                `json:"startedAt,omitempty"`
	LastError       string                `json:"lastError,omitempty"`
}

// SelfTestResult holds the outcome of a loop-free netstack self-test.
type SelfTestResult struct {
	StatusCode  int                `json:"statusCode"`
	URL         string             `json:"url"`
	Body        string             `json:"body"`
	PhysicalNIC string             `json:"physicalNic"`
	Peers       []tunnel.PeerStats `json:"peers"`
}

// Engine coordinates WFP leak protection, process classification, WireGuard tunnel,
// and the active datapath backend (Mode A Wintun or Mode B WinDivert).
type Engine struct {
	mu      sync.Mutex
	state   string
	runCfg  RunConfig
	lastErr string
	started time.Time

	wfpMgr  *wfp.Manager
	tun     *tunnel.RawTunnel
	backend datapath.Backend
	cancel  context.CancelFunc
	roamWG  sync.WaitGroup

	logMu sync.Mutex
	logs  []string
}

// New constructs a stopped Engine.
func New() *Engine {
	return &Engine{
		state: "stopped",
	}
}

func (e *Engine) logf(format string, args ...any) {
	line := fmt.Sprintf("%s %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	e.logMu.Lock()
	e.logs = append(e.logs, line)
	if len(e.logs) > 200 {
		e.logs = e.logs[len(e.logs)-200:]
	}
	e.logMu.Unlock()
}

// Logs returns a copy of recent timestamped log lines.
func (e *Engine) Logs() []string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	out := make([]string, len(e.logs))
	copy(out, e.logs)
	return out
}

func loadRunWireGuardConfig(rc RunConfig) (*config.WireGuardConfig, error) {
	if strings.TrimSpace(rc.ConfigText) != "" {
		return config.ParseWireGuardINI(strings.NewReader(rc.ConfigText))
	}
	if strings.TrimSpace(rc.ConfigPath) != "" {
		return config.LoadWireGuardFile(rc.ConfigPath)
	}
	return nil, errors.New("either ConfigPath or ConfigText is required")
}

type classifierAdapter struct {
	matcher  *classifier.AppMatcher
	resolver *classifier.FlowResolver
}

func (a *classifierAdapter) LookupPID(key datapath.FlowKey) (uint32, bool) {
	return a.resolver.LookupPID(key)
}

func (a *classifierAdapter) MatchPID(pid uint32) bool {
	matched, _ := a.matcher.MatchPID(pid)
	return matched
}

func (a *classifierAdapter) TargetPaths() []string {
	return a.matcher.TargetPaths()
}

// Start brings up the VPN engine in either Mode A (nic) or Mode B (nicless).
func (e *Engine) Start(rc RunConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.state == "running" {
		return errors.New("VPN engine is already running")
	}
	if !wfp.IsAdmin() {
		return errors.New("Administrator privileges are required to start Wintun/WinDivert/WFP")
	}

	if rc.Mode == "" {
		rc.Mode = config.ModeNICLess
	}
	if rc.Mode != config.ModeNIC && rc.Mode != config.ModeNICLess {
		return fmt.Errorf("unsupported mode %q (expected nic or nicless)", rc.Mode)
	}
	if rc.IPv6Policy == "" {
		rc.IPv6Policy = config.IPv6Block
	}
	if rc.NonAllowedPolicy == "" {
		rc.NonAllowedPolicy = config.NonAllowedDrop
	}
	if rc.NonAllowedPolicy != config.NonAllowedDrop && rc.NonAllowedPolicy != config.NonAllowedBypass {
		return fmt.Errorf("unsupported nonAllowedPolicy %q (expected drop or bypass)", rc.NonAllowedPolicy)
	}
	if len(rc.TargetApps) == 0 {
		return errors.New("at least one target application must be specified")
	}

	wgCfg, err := loadRunWireGuardConfig(rc)
	if err != nil {
		e.lastErr = err.Error()
		e.logf("Start failed: %v", err)
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())

	wfpMgr, err := wfp.Open("wfp-vpn")
	if err != nil {
		cancel()
		e.lastErr = err.Error()
		e.logf("Start failed (WFP): %v", err)
		return fmt.Errorf("open WFP dynamic session: %w", err)
	}

	logLevel := device.LogLevelError
	if rc.Verbose {
		logLevel = device.LogLevelVerbose
	}

	rawTun, err := tunnel.StartRaw(ctx, tunnel.RawOptions{
		Config:         wgCfg,
		IPv6Policy:     rc.IPv6Policy,
		PinPhysicalNIC: true,
		LogLevel:       logLevel,
	})
	if err != nil {
		cancel()
		_ = wfpMgr.Close()
		e.lastErr = err.Error()
		e.logf("Start failed (tunnel): %v", err)
		return fmt.Errorf("start WireGuard tunnel: %w", err)
	}

	matcher := classifier.NewAppMatcher(classifier.MatcherConfig{
		Targets:       rc.TargetApps,
		MatchChildren: rc.MatchChildren,
		ExcludeSelf:   true,
		CacheTTL:      2 * time.Second,
	})
	resolver := classifier.NewFlowResolver(250 * time.Millisecond)

	var tunnelDNS netip.Addr
	for _, dns := range wgCfg.ActiveDNS(rc.IPv6Policy) {
		if dns.Is4() {
			tunnelDNS = dns
			break
		}
	}
	if !tunnelDNS.IsValid() {
		tunnelDNS = netip.MustParseAddr("1.1.1.1")
	}

	adapter := &classifierAdapter{
		matcher:  matcher,
		resolver: resolver,
	}

	var backend datapath.Backend
	switch rc.Mode {
	case config.ModeNIC:
		backend, err = datapath.NewWintunBackend(datapath.WintunConfig{
			AdapterName:      rc.AdapterName,
			Tunnel:           rawTun,
			WGConfig:         wgCfg,
			IPv6Policy:       rc.IPv6Policy,
			NonAllowedPolicy: rc.NonAllowedPolicy,
			Classifier:       adapter,
			WFP:              wfpMgr,
			DNSRedirect:      rc.DNSRedirect,
			TunnelDNS:        tunnelDNS,
			Logf:             e.logf,
		})
	case config.ModeNICLess:
		backend, err = datapath.NewWinDivertBackend(datapath.WinDivertConfig{
			Tunnel:           rawTun,
			WGConfig:         wgCfg,
			IPv6Policy:       rc.IPv6Policy,
			NonAllowedPolicy: rc.NonAllowedPolicy,
			Classifier:       adapter,
			WFP:              wfpMgr,
			DNSRedirect:      rc.DNSRedirect,
			TunnelDNS:        tunnelDNS,
			Logf:             e.logf,
		})
	}
	if err != nil {
		cancel()
		_ = rawTun.Close()
		_ = wfpMgr.Close()
		e.lastErr = err.Error()
		e.logf("Start failed (init backend): %v", err)
		return err
	}

	if err := backend.Start(ctx); err != nil {
		cancel()
		_ = backend.Close()
		_ = rawTun.Close()
		_ = wfpMgr.Close()
		e.lastErr = err.Error()
		e.logf("Start failed (backend %s): %v", backend.Name(), err)
		return fmt.Errorf("start backend %s: %w", backend.Name(), err)
	}

	e.wfpMgr = wfpMgr
	e.tun = rawTun
	e.backend = backend
	e.cancel = cancel
	e.runCfg = rc
	e.state = "running"
	e.started = time.Now()
	e.lastErr = ""

	e.roamWG.Add(1)
	go e.roamLoop(ctx)

	e.logf("Engine running (mode=%s ipv6=%s outsideAllowed=%s targets=%v)", rc.Mode, rc.IPv6Policy, rc.NonAllowedPolicy, rc.TargetApps)
	return nil
}

func (e *Engine) roamLoop(ctx context.Context) {
	defer e.roamWG.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.checkRoaming()
		}
	}
}

func (e *Engine) checkRoaming() {
	e.mu.Lock()
	tun := e.tun
	backend := e.backend
	policy := e.runCfg.IPv6Policy
	e.mu.Unlock()

	if tun == nil {
		return
	}
	var probe netip.Addr
	for _, ep := range tun.ResolvedEndpoints() {
		if !ep.Addr().IsLoopback() {
			probe = ep.Addr()
			break
		}
	}
	if !probe.IsValid() {
		return
	}

	cur := tun.PhysicalInterface()
	latest, err := netif.BestInterfaceForAddr(probe)
	if err != nil || latest == nil {
		return
	}
	if wb, ok := backend.(*datapath.WintunBackend); ok && wb.AdapterLUID() != 0 && latest.LUID == wb.AdapterLUID() {
		return
	}
	if cur != nil && cur.Index == latest.Index {
		return
	}

	var idx4, idx6 uint32
	if probe.Is4() {
		idx4 = latest.Index
	} else {
		idx6 = latest.Index
	}
	if policy == config.IPv6Tunnel && idx6 == 0 {
		idx6 = latest.Index
	}
	if err := tun.RebindPhysicalInterface(idx4, idx6, latest); err != nil {
		e.logf("roaming rebind error: %v", err)
		return
	}
	if wb, ok := backend.(*datapath.WintunBackend); ok {
		wb.SetPhysicalInterfaces(idx4, idx6)
	}
	e.logf("Physical NIC changed -> rebound to idx=%d (%s)", latest.Index, latest.Name)
}

// Stop tears down the backend, WireGuard tunnel, and dynamic WFP rules in clean order.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if e.state != "running" {
		e.mu.Unlock()
		return nil
	}
	cancel := e.cancel
	backend := e.backend
	tun := e.tun
	wfpMgr := e.wfpMgr

	e.cancel = nil
	e.backend = nil
	e.tun = nil
	e.wfpMgr = nil
	e.state = "stopped"
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.roamWG.Wait()

	if backend != nil {
		_ = backend.Close()
	}
	if tun != nil {
		_ = tun.Close()
	}
	if wfpMgr != nil {
		_ = wfpMgr.Close()
	}

	e.logf("Engine stopped cleanly")
	return nil
}

// Status returns a snapshot of the engine state, WireGuard counters, and packet stats.
func (e *Engine) Status() StatusSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	snap := StatusSnapshot{
		State:            e.state,
		IsAdmin:          wfp.IsAdmin(),
		Mode:             e.runCfg.Mode,
		IPv6Policy:       e.runCfg.IPv6Policy,
		NonAllowedPolicy: e.runCfg.NonAllowedPolicy,
		TargetApps:       append([]string(nil), e.runCfg.TargetApps...),
		MatchChildren: e.runCfg.MatchChildren,
		DNSRedirect:   e.runCfg.DNSRedirect,
		LastError:     e.lastErr,
	}
	if !e.started.IsZero() && e.state == "running" {
		snap.StartedAt = e.started.Format(time.RFC3339)
	}
	if e.tun != nil {
		if phys := e.tun.PhysicalInterface(); phys != nil {
			snap.PhysicalNIC = phys.Name
			snap.PhysicalIfIndex = phys.Index
		}
		if st, err := e.tun.Stats(); err == nil {
			snap.ListenPort = st.ListenPort
			snap.Peers = st.Peers
		}
	}
	if e.backend != nil {
		snap.PacketStats = e.backend.Stats()
	}
	if e.wfpMgr != nil {
		snap.WFPFilterCount = len(e.wfpMgr.FilterIDs())
	}
	return snap
}

// RunSelfTest starts a temporary Phase 1 netstack tunnel and fetches targetURL through it.
func (e *Engine) RunSelfTest(ctx context.Context, rc RunConfig, targetURL string) (*SelfTestResult, error) {
	if targetURL == "" {
		targetURL = "https://api.ipify.org"
	}
	wgCfg, err := loadRunWireGuardConfig(rc)
	if err != nil {
		return nil, err
	}
	policy := rc.IPv6Policy
	if policy == "" {
		policy = config.IPv6Block
	}

	tun, err := tunnel.Start(ctx, tunnel.Options{
		Config:         wgCfg,
		IPv6Policy:     policy,
		PinPhysicalNIC: true,
		LogLevel:       device.LogLevelError,
	})
	if err != nil {
		return nil, err
	}
	defer tun.Close()

	resp, err := tun.HTTPClient(15 * time.Second).Get(targetURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}
	stats, _ := tun.Stats()
	physName := ""
	if phys := tun.PhysicalInterface(); phys != nil {
		physName = fmt.Sprintf("%s (idx %d)", phys.Name, phys.Index)
	}

	res := &SelfTestResult{
		StatusCode:  resp.StatusCode,
		URL:         targetURL,
		Body:        strings.TrimSpace(string(body)),
		PhysicalNIC: physName,
		Peers:       stats.Peers,
	}
	e.logf("SelfTest OK: %s -> HTTP %d (%s)", targetURL, res.StatusCode, res.Body)
	return res, nil
}
