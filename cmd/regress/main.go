//go:build windows

// File: cmd/regress/main.go
// Purpose: Automated 5-stage live regression test runner verifying baseline ISP egress,
// Phase 1 netstack self-test, Mode B (WinDivert), Mode A (Wintun), and GUI API auth/control.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/local/wfp-vpn/internal/config"
	"github.com/local/wfp-vpn/internal/engine"
	"github.com/local/wfp-vpn/internal/gui"
	"github.com/local/wfp-vpn/internal/wfp"
)

type probeResult struct {
	Exe           string `json:"exe"`
	PID           int    `json:"pid"`
	Status        int    `json:"status"`
	IP            string `json:"ip"`
	Warp          string `json:"warp"`
	Colo          string `json:"colo"`
	DownloadBytes int64  `json:"downloadBytes"`
	DNSOK         bool   `json:"dnsOK"`
	Error         string `json:"error"`
}

const (
	ipifyURL    = "https://api.ipify.org"
	traceURL    = "https://1.1.1.1/cdn-cgi/trace"
	downloadURL = "https://speed.cloudflare.com/__down?bytes=65536"
	dnsServer   = "1.1.1.1:53"
)

func main() {
	cfgPath := flag.String("config", `configs\wg.conf`, "path to working WireGuard .conf file")
	targetBin := flag.String("target-bin", "probe_target.exe", "target probe executable")
	bypassBin := flag.String("bypass-bin", "probe_bypass.exe", "bypass probe executable")
	modeFlag := flag.String("mode", "all", "stages to run: all | nicless | nic")
	flag.Parse()

	if !wfp.IsAdmin() {
		fmt.Fprintln(os.Stderr, "FAIL: regress.exe must be run as Administrator")
		os.Exit(1)
	}

	absCfg, err := filepath.Abs(*cfgPath)
	mustOK("resolve config path", err)
	absTarget, err := filepath.Abs(*targetBin)
	mustOK("resolve target binary", err)
	absBypass, err := filepath.Abs(*bypassBin)
	mustOK("resolve bypass binary", err)

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if mode != "all" && mode != "nicless" && mode != "nic" {
		fmt.Fprintf(os.Stderr, "invalid -mode %q\n", *modeFlag)
		os.Exit(2)
	}

	// Stage 1: Baseline (No VPN)
	fmt.Println("=== Stage 1: Baseline (No VPN) ===")
	if hasInterface("WfpVPN") {
		failStage("Stage 1", fmt.Errorf("unexpected WfpVPN interface present before test"), nil)
	}
	baseTarget, err := runProbe(absTarget, ipifyURL, "", "")
	if err != nil {
		failStage("Stage 1 (target baseline)", err, nil)
	}
	baseBypass, err := runProbe(absBypass, ipifyURL, "", "")
	if err != nil {
		failStage("Stage 1 (bypass baseline)", err, nil)
	}
	if baseTarget.IP == "" || baseBypass.IP != baseTarget.IP {
		failStage("Stage 1", fmt.Errorf("unexpected baseline IPs target=%q bypass=%q", baseTarget.IP, baseBypass.IP), nil)
	}
	baselineIP := baseTarget.IP
	fmt.Printf("PASS Stage 1: baselineIP=%s (no WfpVPN NIC)\n", baselineIP)

	// Stage 2: Phase 1 SelfTest
	fmt.Println("=== Stage 2: Phase 1 Netstack Self-Test ===")
	eng := engine.New()
	defer eng.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	stRes, err := eng.RunSelfTest(ctx, engine.RunConfig{
		ConfigPath: absCfg,
		IPv6Policy: config.IPv6Block,
	}, traceURL)
	cancel()
	if err != nil {
		failStage("Stage 2", err, eng)
	}
	if stRes.StatusCode != 200 || !strings.Contains(stRes.Body, "warp=on") {
		failStage("Stage 2", fmt.Errorf("unexpected selftest response HTTP %d: %s", stRes.StatusCode, stRes.Body), eng)
	}
	stIP := parseTraceField(stRes.Body, "ip")
	if stIP == "" || stIP == baselineIP {
		failStage("Stage 2", fmt.Errorf("selftest exit IP %q matched baseline %q", stIP, baselineIP), eng)
	}
	fmt.Printf("PASS Stage 2: HTTP %d warp=on exitIP=%s via %s\n", stRes.StatusCode, stIP, stRes.PhysicalNIC)

	// Stage 3: Mode B (NIC-Less via WinDivert)
	if mode == "all" || mode == "nicless" {
		fmt.Println("=== Stage 3: Mode B (NIC-Less via WinDivert) ===")
		if err := runModeRegression(eng, absCfg, absTarget, absBypass, baselineIP, config.ModeNICLess); err != nil {
			failStage("Stage 3 (Mode B)", err, eng)
		}
	}

	// Stage 4: Mode A (Virtual NIC via Wintun)
	if mode == "all" || mode == "nic" {
		fmt.Println("=== Stage 4: Mode A (Virtual NIC via Wintun) ===")
		if err := runModeRegression(eng, absCfg, absTarget, absBypass, baselineIP, config.ModeNIC); err != nil {
			failStage("Stage 4 (Mode A)", err, eng)
		}
	}

	// Stage 5: GUI Control API Self-Test Regression
	fmt.Println("=== Stage 5: GUI Control API Regression ===")
	if err := runGUIRegression(absCfg, baselineIP); err != nil {
		failStage("Stage 5 (GUI API)", err, eng)
	}

	fmt.Println("ALL REGRESSION STAGES PASSED")
}

func runModeRegression(
	eng *engine.Engine,
	absCfg, absTarget, absBypass, baselineIP string,
	mode config.Mode,
) (retErr error) {
	err := eng.Start(engine.RunConfig{
		ConfigPath:    absCfg,
		Mode:          mode,
		IPv6Policy:    config.IPv6Block,
		TargetApps:    []string{absTarget},
		MatchChildren: true,
		DNSRedirect:   true,
		AdapterName:   "WfpVPN",
	})
	if err != nil {
		return fmt.Errorf("eng.Start(%s): %w", mode, err)
	}
	stopped := false
	defer func() {
		if !stopped {
			if retErr != nil {
				dumpEngineStatus(eng)
			}
			_ = eng.Stop()
		}
	}()

	if mode == config.ModeNICLess {
		if hasInterface("WfpVPN") {
			return fmt.Errorf("Mode B created unexpected WfpVPN interface")
		}
	} else {
		if !hasInterface("WfpVPN") {
			return fmt.Errorf("Mode A did not create WfpVPN interface")
		}
		time.Sleep(1500 * time.Millisecond)
	}

	tgt, err := runProbe(absTarget, traceURL, downloadURL, dnsServer)
	if err != nil {
		return fmt.Errorf("target probe failed: %w", err)
	}
	if tgt.Warp != "on" {
		return fmt.Errorf("target probe expected warp=on, got %+v", tgt)
	}
	if tgt.IP == "" || tgt.IP == baselineIP {
		return fmt.Errorf("target probe IP %q did not change from baseline %q", tgt.IP, baselineIP)
	}
	if tgt.DownloadBytes != 65536 {
		return fmt.Errorf("target probe downloadBytes=%d, want 65536 (MSS clamping check)", tgt.DownloadBytes)
	}
	if !tgt.DNSOK {
		return fmt.Errorf("target probe UDP DNS check failed")
	}

	byp, err := runProbe(absBypass, ipifyURL, "", "")
	if err != nil {
		return fmt.Errorf("bypass probe failed: %w", err)
	}
	if byp.IP != baselineIP {
		return fmt.Errorf("bypass probe expected ip=%s, got %+v", baselineIP, byp)
	}

	if mode == config.ModeNIC {
		// Wait past the 5s roamLoop interval to ensure Wintun does not self-rebind.
		time.Sleep(6 * time.Second)
		tgtAfterRoam, err := runProbe(absTarget, traceURL, "", "")
		if err != nil {
			return fmt.Errorf("post-roam target probe failed: %w", err)
		}
		if tgtAfterRoam.Warp != "on" {
			return fmt.Errorf("post-roam target probe expected warp=on, got %+v", tgtAfterRoam)
		}
	}

	st := eng.Status()
	if st.PacketStats.TunneledPackets == 0 {
		return fmt.Errorf("expected TunneledPackets > 0, got %+v", st.PacketStats)
	}
	if st.PacketStats.BypassedPackets == 0 {
		return fmt.Errorf("expected BypassedPackets > 0, got %+v", st.PacketStats)
	}
	if len(st.Peers) == 0 || st.Peers[0].LastHandshakeSec == 0 || st.Peers[0].RxBytes == 0 || st.Peers[0].TxBytes == 0 {
		return fmt.Errorf("expected active WireGuard handshake & bytes, got peers=%+v", st.Peers)
	}
	if mode == config.ModeNIC && st.WFPFilterCount == 0 {
		return fmt.Errorf("expected WFPFilterCount > 0 in Mode A")
	}

	if err := eng.Stop(); err != nil {
		return fmt.Errorf("eng.Stop(%s): %w", mode, err)
	}
	stopped = true

	if mode == config.ModeNIC && hasInterface("WfpVPN") {
		return fmt.Errorf("WfpVPN interface still present after Mode A stop")
	}

	recovered, err := runProbe(absTarget, ipifyURL, "", "")
	if err != nil {
		return fmt.Errorf("post-stop recovery probe failed: %w", err)
	}
	if recovered.IP != baselineIP {
		return fmt.Errorf("post-stop probe expected ip=%s, got %+v", baselineIP, recovered)
	}

	fmt.Printf("PASS %s: target warp=on ip=%s (64KiB DL=%d, DNS=%v) | bypass ip=%s | tunneled=%d bypassed=%d tx=%d rx=%d | clean stop\n",
		mode, tgt.IP, tgt.DownloadBytes, tgt.DNSOK, byp.IP,
		st.PacketStats.TunneledPackets, st.PacketStats.BypassedPackets,
		st.Peers[0].TxBytes, st.Peers[0].RxBytes)
	return nil
}

func runGUIRegression(absCfg, baselineIP string) error {
	eng := engine.New()
	defer eng.Stop()

	srv, err := gui.NewServer(eng, absCfg)
	if err != nil {
		return err
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthorized must be 401.
	respUnauth, err := http.Get(ts.URL + "/api/status")
	if err != nil {
		return err
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("expected 401 without token, got %d", respUnauth.StatusCode)
	}

	// 2. Authenticated /api/status and /api/processes.
	for _, ep := range []string{"/api/status", "/api/processes"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+ep, nil)
		req.Header.Set("X-WfpVPN-Token", srv.Token())
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s status=%d", ep, r.StatusCode)
		}
	}

	// 3. Authenticated POST /api/selftest using working config.
	payload, _ := json.Marshal(engine.RunConfig{
		ConfigPath: absCfg,
		IPv6Policy: config.IPv6Block,
	})
	reqST, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/selftest", bytes.NewReader(payload))
	reqST.Header.Set("X-WfpVPN-Token", srv.Token())
	reqST.Header.Set("Content-Type", "application/json")
	rST, err := http.DefaultClient.Do(reqST)
	if err != nil {
		return err
	}
	defer rST.Body.Close()
	if rST.StatusCode != http.StatusOK {
		return fmt.Errorf("POST /api/selftest status=%d", rST.StatusCode)
	}
	var st engine.SelfTestResult
	if err := json.NewDecoder(rST.Body).Decode(&st); err != nil {
		return err
	}
	if st.StatusCode != 200 || st.Body == "" || st.Body == baselineIP {
		return fmt.Errorf("unexpected GUI selftest result: %+v", st)
	}
	fmt.Printf("PASS Stage 5: GUI auth (401/200) + /api/selftest -> HTTP %d exitIP=%s\n", st.StatusCode, st.Body)
	return nil
}

func runProbe(binPath, urlStr, dlURL, dns string) (probeResult, error) {
	args := []string{"-url", urlStr, "-timeout", "12s"}
	if dlURL != "" {
		args = append(args, "-download", dlURL)
	}
	if dns != "" {
		args = append(args, "-dns", dns)
	}
	cmd := exec.Command(binPath, args...)
	out, err := cmd.CombinedOutput()
	var res probeResult
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &res); jerr != nil {
		return res, fmt.Errorf("exec %s err=%v raw=%q", filepath.Base(binPath), err, string(out))
	}
	if err != nil {
		return res, fmt.Errorf("%s failed (%v): %s", filepath.Base(binPath), err, res.Error)
	}
	return res, nil
}

func hasInterface(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifc := range ifaces {
		if strings.EqualFold(ifc.Name, name) {
			return true
		}
	}
	return false
}

func parseTraceField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k == key {
			return v
		}
	}
	return ""
}

func mustOK(label string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", label, err)
		os.Exit(1)
	}
}

func dumpEngineStatus(eng *engine.Engine) {
	if eng == nil {
		return
	}
	st := eng.Status()
	fmt.Fprintf(os.Stderr, "--- Engine Status (pre-stop) ---\nstate=%s mode=%s nic=%s(idx=%d) listenPort=%d wfpFilters=%d stats=%+v peers=%+v\n",
		st.State, st.Mode, st.PhysicalNIC, st.PhysicalIfIndex, st.ListenPort, st.WFPFilterCount, st.PacketStats, st.Peers)
}

func failStage(stage string, err error, eng *engine.Engine) {
	fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", stage, err)
	if eng != nil {
		st := eng.Status()
		if st.State == "running" {
			dumpEngineStatus(eng)
		}
		_ = eng.Stop()
		if logs := eng.Logs(); len(logs) > 0 {
			fmt.Fprintln(os.Stderr, "--- Engine Logs ---")
			for _, l := range logs {
				fmt.Fprintln(os.Stderr, l)
			}
		}
	}
	os.Exit(1)
}
