# WfpVPN

A pure-Go (`CGO_ENABLED=0`) per-application WireGuard VPN for Windows with **zero custom kernel drivers** and **zero code-signing certificates** required. Built using pre-signed **Wintun** (`wintun.dll`), pre-signed **WinDivert** (`WinDivert.dll` + `WinDivert64.sys`), Windows **WFP** user-mode filter APIs (`fwpuclnt.dll`), `wireguard-go`, and gVisor `netstack`.

## Features

- **Per-Application Routing:** Match target apps by full `.exe` path, executable basename (e.g. `msedge.exe`), or explicit `pid:<PID>`, with optional child-process inheritance.
- **Two Data-Plane Modes:**
  - **Mode B — NIC-Less (`nicless`, default):** Uses WinDivert `SOCKET` + `NETWORK` layers with stateful L3/L4 NAT, bidirectional TCP MSS clamping (`SYN` + `SYN-ACK`), LSO TCP segmentation, UDP:53 DNS redirect, and dynamic WFP IPv6 leak blocking — no virtual network adapter created.
  - **Mode A — Virtual NIC (`nic`):** Uses pre-signed Wintun (`wintun.dll`), split default routes (`0.0.0.0/1` + `128.0.0.0/1`), an isolated gVisor `DirectBypassStack` pinned to the physical NIC for non-target apps, dynamic WFP `AllowedInterfaceLUID` leak guard, and roaming NIC detection.
- **Outside `AllowedIPs` Policy:** Choose `drop` (strict kill-switch for destinations outside `Peer.AllowedIPs`) or `bypass` (send outside-`AllowedIPs` traffic via the default gateway / physical NIC).
- **IPv6 Policy (`IPv4`-first, IPv6-ready):** `block` (block IPv6 leaks via WFP/bind), `tunnel` (dual-stack WireGuard tunnel), or `bypass`.
- **Desktop Web Control UI (`wfpvpn gui`):** Loopback-only (`127.0.0.1:17890`) token-authenticated control panel with live packet/WireGuard telemetry, active socket inspection, config editor, and loop-free `netstack` self-test.

## Quick Start (Release ZIP)

1. Download and extract `wfpvpn-v0.1.0-windows-amd64.zip`.
2. Ensure `wfpvpn.exe`, `wintun.dll`, `WinDivert.dll`, and `WinDivert64.sys` stay in the same folder.
3. Place your WireGuard config at `configs\wg.conf` (see `configs\wg.conf.example`).
4. Open an **Administrator** terminal in the extracted directory:

```powershell
# Launch the desktop GUI control panel
.\wfpvpn.exe gui

# Or run CLI directly in Mode B (NIC-Less via WinDivert)
.\wfpvpn.exe run -config configs\wg.conf -mode nicless -apps msedge.exe -children=true -dns-redirect=true -ipv6=block -outside-allowed=drop

# Or target a specific running browser/helper PID in NIC-Less mode
.\wfpvpn.exe run -config configs\wg.conf -mode nicless -apps pid:16700 -dns-redirect=true -outside-allowed=bypass

# Or run Mode A (Virtual NIC via Wintun)
.\wfpvpn.exe run -config configs\wg.conf -mode nic -apps curl.exe -adapter WfpVPN
```

### Other CLI Utilities

```powershell
.\wfpvpn.exe selftest -config configs\wg.conf       # Loop-free userspace netstack WireGuard handshake & HTTP check
.\wfpvpn.exe inspect-net -target 1.1.1.1           # Discover active physical egress NIC
.\wfpvpn.exe inspect-proc -exe msedge.exe          # Inspect live TCP/UDP sockets and owning PIDs
.\wfpvpn.exe wfp-test -block-app C:\Windows\System32\curl.exe   # Verify dynamic WFP leak-guard auto-cleanup
```

## Building from Source

Requires Go 1.27+ (`CGO_ENABLED=0` — no C compiler required).

```powershell
$env:CGO_ENABLED = "0"
go vet ./...
go build -trimpath -ldflags="-s -w" -o bin\wfpvpn.exe .\cmd\wfpvpn
```

Before running `bin\wfpvpn.exe`, place the pre-signed third-party runtime binaries into `bin\`:
- `wintun.dll` (`amd64` from official Wintun v0.14.1 release)
- `WinDivert.dll` & `WinDivert64.sys` (`x64` from official WinDivert v2.2.2-A release)

## Live 5-Stage Regression Suite

With a valid WireGuard config at `bin\configs\wg.conf` and all binaries built into `bin\`:

```powershell
go build -o bin\probe_target.exe .\cmd\probe
go build -o bin\probe_bypass.exe .\cmd\probe
go build -o bin\regress.exe .\cmd\regress

cd bin
.\regress.exe -config configs\wg.conf -mode all
```

Stages verified:
1. **Baseline (No VPN):** Confirms direct ISP exit IP and no stale `WfpVPN` adapter.
2. **Phase 1 Netstack Self-Test:** Loop-free WireGuard HTTP verification over gVisor `netstack`.
3. **Mode B (`nicless`):** Verifies zero virtual NIC created, target exit IP / TLS 64 KiB download / UDP:53 DNS inside WireGuard, bypass process on ISP IP, and clean stop.
4. **Mode A (`nic`):** Verifies `WfpVPN` adapter creation, split routing, bypass stack, roaming stability, and clean teardown.
5. **GUI Control API:** Verifies `401` unauthenticated rejection, `200` on `/api/status` & `/api/processes`, and live `POST /api/selftest`.

## Repository Layout

```text
cmd/
  wfpvpn/     # Main CLI + desktop GUI entrypoint
  probe/      # Target/bypass probe binary for regression testing
  regress/    # 5-stage automated live regression runner
configs/      # Sample wg.conf.example (user .conf files are gitignored)
internal/
  classifier/ # Win32 process image resolution, AppMatcher (path/name/pid), IP Helper socket table resolver
  config/     # Dual-stack WireGuard .conf parser, AllowedIPs & IPv6Policy filtering, UAPI builder
  datapath/   # Shared packet helpers/MSS/LSO segmentation, NATTable, WinDivert Mode B, Wintun Mode A + DirectBypassStack
  engine/     # Orchestrator lifecycle, physical NIC roaming detection, telemetry snapshots
  gui/        # Loopback HTTP server, X-WfpVPN-Token auth, embedded single-page HTML UI
  netif/      # Windows IP Helper routing/interface discovery, socket NIC pinning, Wintun LUID/IP/route configuration
  tunnel/     # wireguard-go NetstackTunnel (self-test) & ChannelTUN RawTunnel (Mode A/B)
  wfp/        # Pure-syscall dynamic Windows Filtering Platform (FWPM_SESSION_FLAG_DYNAMIC) leak guard
```

## Third-Party Components & Licenses

- **Wintun** (`wintun.dll`) — pre-signed WireGuard Layer 3 TUN driver for Windows (MIT / Pre-built binary license).
- **WinDivert** (`WinDivert.dll`, `WinDivert64.sys`) — dual-licensed under LGPLv3 / GPLv2 (see `THIRD_PARTY_LICENSES/WinDivert-LICENSE.txt` in release archives).
- **wireguard-go** & **gVisor netstack** — MIT / BSD / Apache-2.0 Go modules declared in `go.mod`.
