// File: cmd/wfpvpn/main.go
// Purpose: Implements the wfpvpn CLI and desktop GUI entrypoint (run, gui, selftest,
// inspect-net, inspect-proc, wfp-test) for managing per-app WireGuard tunnels.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/local/wfp-vpn/internal/classifier"
	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/datapath"
	"github.com/local/wfp-vpn/internal/engine"
	"github.com/local/wfp-vpn/internal/gui"
	"github.com/local/wfp-vpn/internal/netif"
	"github.com/local/wfp-vpn/internal/tunnel"
	"github.com/local/wfp-vpn/internal/wfp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "run":
		os.Exit(runVPN(os.Args[2:]))
	case "gui":
		os.Exit(runGUI(os.Args[2:]))
	case "inspect-net":
		os.Exit(runInspectNet(os.Args[2:]))
	case "inspect-proc":
		os.Exit(runInspectProc(os.Args[2:]))
	case "wfp-test":
		os.Exit(runWFPTest(os.Args[2:]))
	case "selftest":
		os.Exit(runSelfTest(os.Args[2:]))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: wfpvpn <command> [flags]")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  run           Run per-app WireGuard VPN in nic (Wintun) or nicless (WinDivert) mode")
	fmt.Fprintln(os.Stderr, "  gui           Launch the local desktop GUI control panel")
	fmt.Fprintln(os.Stderr, "  inspect-net   Discover the physical egress NIC for a target IP")
	fmt.Fprintln(os.Stderr, "  inspect-proc  Inspect active sockets, owning PIDs, and app matching")
	fmt.Fprintln(os.Stderr, "  wfp-test      Test dynamic user-mode WFP leak-guard filters (Admin)")
	fmt.Fprintln(os.Stderr, "  selftest      Run loop-free userspace WireGuard tunnel self-test")
}

func runInspectNet(args []string) int {
	fs := flag.NewFlagSet("inspect-net", flag.ExitOnError)
	target := fs.String("target", "1.1.1.1", "destination IP address to probe")
	_ = fs.Parse(args)

	addr, err := netip.ParseAddr(*target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid target IP %q: %v\n", *target, err)
		return 1
	}
	iface, err := netif.BestInterfaceForAddr(addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "BestInterfaceForAddr(%s): %v\n", addr, err)
		return 1
	}

	fmt.Printf("Target:    %s\n", addr)
	fmt.Printf("IfIndex:   %d\n", iface.Index)
	fmt.Printf("LUID:      0x%x\n", iface.LUID)
	fmt.Printf("Name:      %s\n", iface.Name)
	fmt.Printf("MAC:       %s\n", iface.HardwareAddr)
	fmt.Printf("Addresses: %v\n", iface.Addrs)
	return 0
}

func runInspectProc(args []string) int {
	fs := flag.NewFlagSet("inspect-proc", flag.ExitOnError)
	exeFilter := fs.String("exe", "", "filter by executable name or path (comma-separated)")
	children := fs.Bool("children", false, "include child processes of -exe targets")
	tables := fs.Bool("tables", true, "list active TCP/UDP sockets from IP Helper tables")
	includeV6 := fs.Bool("v6", false, "include IPv6 sockets")
	_ = fs.Parse(args)

	var targets []string
	if *exeFilter != "" {
		for _, part := range strings.Split(*exeFilter, ",") {
			if s := strings.TrimSpace(part); s != "" {
				targets = append(targets, s)
			}
		}
	}

	matcher := classifier.NewAppMatcher(classifier.MatcherConfig{
		Targets:       targets,
		MatchChildren: *children,
		ExcludeSelf:   false,
	})

	if !*tables {
		fmt.Printf("SelfPID=%d TargetPaths=%v TargetNames=%v\n",
			matcher.SelfPID(), matcher.TargetPaths(), matcher.TargetNames())
		return 0
	}

	flows, err := classifier.ListActiveFlows(*includeV6)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ListActiveFlows: %v\n", err)
		return 1
	}

	resolver := classifier.NewFlowResolver(500 * time.Millisecond)
	_ = resolver // retains resolver linkage for diagnostics

	fmt.Printf("%-5s %-23s -> %-23s %-7s %s\n", "PROTO", "LOCAL", "REMOTE", "PID", "EXECUTABLE")
	for _, f := range flows {
		matched, info := matcher.MatchPID(f.PID)
		if len(targets) > 0 && !matched {
			continue
		}
		protoName := "OTHER"
		switch f.Key.Proto {
		case datapath.ProtoTCP:
			protoName = "TCP"
		case datapath.ProtoUDP:
			protoName = "UDP"
		}
		if f.Key.IsIPv6 {
			protoName += "6"
		}
		exe := info.ExePath
		if exe == "" {
			exe = "<inaccessible>"
		}
		local := netip.AddrPortFrom(f.Key.SrcAddr, f.Key.SrcPort).String()
		remote := "*"
		if f.Key.Proto == datapath.ProtoTCP {
			remote = netip.AddrPortFrom(f.Key.DstAddr, f.Key.DstPort).String()
		}
		fmt.Printf("%-5s %-23s -> %-23s %-7d %s\n", protoName, local, remote, f.PID, exe)
	}
	return 0
}

func runWFPTest(args []string) int {
	fs := flag.NewFlagSet("wfp-test", flag.ExitOnError)
	blockApp := fs.String("block-app", "", "full path to executable to block (e.g. C:\\Windows\\System32\\curl.exe)")
	blockV4 := fs.Bool("v4", true, "block IPv4 outbound connections")
	blockV6 := fs.Bool("v6", true, "block IPv6 outbound connections")
	allowLoopback := fs.Bool("allow-loopback", true, "allow loopback connections")
	duration := fs.Duration("duration", 15*time.Second, "how long to keep the dynamic WFP filters active")
	_ = fs.Parse(args)

	if *blockApp == "" {
		fmt.Fprintln(os.Stderr, "-block-app is required")
		return 2
	}
	if !wfp.IsAdmin() {
		fmt.Fprintln(os.Stderr, "wfp-test requires Administrator privileges (run from an elevated PowerShell).")
		return 1
	}

	mgr, err := wfp.Open("wfp-vpn-test")
	if err != nil {
		fmt.Fprintf(os.Stderr, "wfp.Open: %v\n", err)
		return 1
	}
	defer mgr.Close()

	if selfExe, err := os.Executable(); err == nil {
		if permitIDs, err := mgr.PermitApp(selfExe, 15); err != nil {
			fmt.Fprintf(os.Stderr, "PermitApp(%s): %v\n", selfExe, err)
			return 1
		} else {
			fmt.Printf("Permitted self (%s): filterIDs=%v\n", selfExe, permitIDs)
		}
	}

	blockIDs, err := mgr.BlockApp(wfp.BlockAppOptions{
		ExePath:       *blockApp,
		BlockV4:       *blockV4,
		BlockV6:       *blockV6,
		AllowLoopback: *allowLoopback,
		Weight:        5,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "BlockApp(%s): %v\n", *blockApp, err)
		return 1
	}

	fmt.Printf("Blocked %s (v4=%v v6=%v allowLoopback=%v): filterIDs=%v\n",
		*blockApp, *blockV4, *blockV6, *allowLoopback, blockIDs)
	fmt.Printf("Dynamic WFP session active for %s (press Ctrl+C or terminate process to verify auto-cleanup)...\n", *duration)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	select {
	case <-time.After(*duration):
		fmt.Println("Duration elapsed; closing dynamic WFP session.")
	case sig := <-sigCh:
		fmt.Printf("Received %s; closing dynamic WFP session.\n", sig)
	}
	return 0
}

func runSelfTest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to WireGuard .conf file")
	targetURL := fs.String("url", "https://api.ipify.org", "HTTP(S) URL to fetch through the tunnel")
	timeout := fs.Duration("timeout", 15*time.Second, "overall self-test timeout")
	ipv6Flag := fs.String("ipv6", string(config.IPv6Block), "IPv6 policy: block | tunnel")
	verbose := fs.Bool("verbose", false, "enable verbose wireguard-go logging")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		return 2
	}

	policy := config.IPv6Policy(strings.ToLower(*ipv6Flag))
	if policy != config.IPv6Block && policy != config.IPv6Tunnel {
		fmt.Fprintf(os.Stderr, "invalid -ipv6 policy %q (expected block or tunnel)\n", *ipv6Flag)
		return 2
	}

	cfg, err := config.LoadWireGuardFile(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}

	logLevel := device.LogLevelError
	if *verbose {
		logLevel = device.LogLevelVerbose
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	tun, err := tunnel.Start(ctx, tunnel.Options{
		Config:         cfg,
		IPv6Policy:     policy,
		PinPhysicalNIC: true,
		LogLevel:       logLevel,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start tunnel: %v\n", err)
		return 1
	}
	defer tun.Close()

	if phys := tun.PhysicalInterface(); phys != nil {
		fmt.Printf("Pinned physical NIC: idx=%d name=%q mac=%s\n", phys.Index, phys.Name, phys.HardwareAddr)
	} else {
		fmt.Println("Physical NIC pinning: skipped (loopback or no remote endpoint)")
	}

	resp, err := tun.HTTPClient(*timeout).Get(*targetURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTP GET %s via tunnel failed: %v\n", *targetURL, err)
		return 1
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read response: %v\n", err)
		return 1
	}

	stats, err := tun.Stats()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read tunnel stats: %v\n", err)
		return 1
	}

	fmt.Printf("HTTP %d from %s: %s\n", resp.StatusCode, *targetURL, strings.TrimSpace(string(body)))
	for i, p := range stats.Peers {
		fmt.Printf("Peer[%d] endpoint=%s handshake=%d tx=%d rx=%d\n",
			i, p.Endpoint, p.LastHandshakeSec, p.TxBytes, p.RxBytes)
	}
	return 0
}

func runVPN(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to WireGuard .conf file")
	modeFlag := fs.String("mode", string(config.ModeNICLess), "VPN mode: nic (Wintun) | nicless (WinDivert)")
	appsFlag := fs.String("apps", "", "comma-separated target .exe names or full paths")
	children := fs.Bool("children", true, "match child processes of target apps")
	ipv6Flag := fs.String("ipv6", string(config.IPv6Block), "IPv6 policy: block | tunnel | bypass")
	outsideAllowed := fs.String("outside-allowed", string(config.NonAllowedDrop), "action for targeted-app traffic outside AllowedIPs: drop | bypass")
	dnsRedirect := fs.Bool("dns-redirect", true, "redirect target apps UDP:53 to WireGuard DNS")
	adapterName := fs.String("adapter", "WfpVPN", "Wintun adapter name (nic mode)")
	verbose := fs.Bool("verbose", false, "verbose WireGuard logging")
	_ = fs.Parse(args)

	if *cfgPath == "" || *appsFlag == "" {
		fmt.Fprintln(os.Stderr, "-config and -apps are required")
		return 2
	}

	var targets []string
	for _, s := range strings.Split(*appsFlag, ",") {
		if t := strings.TrimSpace(s); t != "" {
			targets = append(targets, t)
		}
	}

	eng := engine.New()
	err := eng.Start(engine.RunConfig{
		ConfigPath:       *cfgPath,
		Mode:             config.Mode(strings.ToLower(*modeFlag)),
		IPv6Policy:       config.IPv6Policy(strings.ToLower(*ipv6Flag)),
		NonAllowedPolicy: config.NonAllowedPolicy(strings.ToLower(strings.TrimSpace(*outsideAllowed))),
		TargetApps:       targets,
		MatchChildren:    *children,
		DNSRedirect:      *dnsRedirect,
		AdapterName:      *adapterName,
		Verbose:          *verbose,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start VPN failed: %v\n", err)
		return 1
	}

	st := eng.Status()
	fmt.Printf("WfpVPN running (mode=%s ipv6=%s outsideAllowed=%s physicalNIC=%q idx=%d apps=%v)\n",
		st.Mode, st.IPv6Policy, st.NonAllowedPolicy, st.PhysicalNIC, st.PhysicalIfIndex, st.TargetApps)
	fmt.Println("Press Ctrl+C to stop cleanly...")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case sig := <-sigCh:
			fmt.Printf("\nReceived %s, shutting down...\n", sig)
			_ = eng.Stop()
			return 0
		case <-ticker.C:
			cur := eng.Status()
			fmt.Printf("[stats] tunneled=%d bypassed=%d dropped=%d dns=%d wfp=%d\n",
				cur.PacketStats.TunneledPackets,
				cur.PacketStats.BypassedPackets,
				cur.PacketStats.DroppedPackets,
				cur.PacketStats.DNSRedirected,
				cur.WFPFilterCount,
			)
		}
	}
}

func resolveDefaultGUIConfig() string {
	candidates := []string{
		filepath.Join("configs", "wg.conf"),
	}
	if exe, err := os.Executable(); err == nil {
		root := filepath.Dir(filepath.Dir(exe))
		candidates = append(candidates,
			filepath.Join(root, "configs", "wg.conf"),
			filepath.Join("configs", "wg.conf.example"),
			filepath.Join(root, "configs", "wg.conf.example"),
		)
	} else {
		candidates = append(candidates, filepath.Join("configs", "wg.conf.example"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return filepath.Join("configs", "wg.conf.example")
}

func runGUI(args []string) int {
	fs := flag.NewFlagSet("gui", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:17890", "loopback listen address")
	cfgPath := fs.String("config", resolveDefaultGUIConfig(), "default WireGuard .conf path to display")
	noOpen := fs.Bool("no-open", false, "do not auto-open desktop window")
	_ = fs.Parse(args)

	eng := engine.New()
	defer eng.Stop()

	srv, err := gui.NewServer(eng, *cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gui.NewServer: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.ListenAndServe(ctx, *addr, !*noOpen); err != nil {
		fmt.Fprintf(os.Stderr, "GUI server error: %v\n", err)
		return 1
	}
	return 0
}
