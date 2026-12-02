// File: cmd/probe/main.go
// Purpose: Standalone HTTP/HTTPS/DNS probe binary used as target and bypass test
// processes during live per-application VPN regression verification.

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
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

func main() {
	urlFlag := flag.String("url", "https://1.1.1.1/cdn-cgi/trace", "Cloudflare trace URL")
	downloadFlag := flag.String("download", "", "optional URL to download and count bytes")
	dnsFlag := flag.String("dns", "", "optional UDP host:port DNS server to query")
	timeout := flag.Duration("timeout", 12*time.Second, "overall timeout")
	flag.Parse()

	exe, _ := os.Executable()
	res := probeResult{
		Exe: exe,
		PID: os.Getpid(),
	}

	dialer := &net.Dialer{Timeout: *timeout}
	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		},
	}

	fail := func(err error) {
		res.Error = err.Error()
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		os.Exit(1)
	}

	resp, err := client.Get(*urlFlag)
	if err != nil {
		fail(fmt.Errorf("GET %s: %w", *urlFlag, err))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	resp.Body.Close()
	if err != nil {
		fail(fmt.Errorf("read trace: %w", err))
	}
	res.Status = resp.StatusCode
	trimmed := strings.TrimSpace(string(body))
	if strings.Contains(trimmed, "warp=") {
		for _, line := range strings.Split(trimmed, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ip":
				res.IP = v
			case "warp":
				res.Warp = v
			case "colo":
				res.Colo = v
			}
		}
	} else {
		res.IP = trimmed
	}
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("unexpected HTTP status %d", resp.StatusCode))
	}

	if *downloadFlag != "" {
		dresp, err := client.Get(*downloadFlag)
		if err != nil {
			fail(fmt.Errorf("GET %s: %w", *downloadFlag, err))
		}
		n, err := io.Copy(io.Discard, dresp.Body)
		dresp.Body.Close()
		if err != nil {
			fail(fmt.Errorf("read download: %w", err))
		}
		if dresp.StatusCode != http.StatusOK {
			fail(fmt.Errorf("download status %d", dresp.StatusCode))
		}
		res.DownloadBytes = n
	}

	if *dnsFlag != "" {
		if err := queryUDP4DNS(*dnsFlag, *timeout); err != nil {
			fail(fmt.Errorf("DNS query %s: %w", *dnsFlag, err))
		}
		res.DNSOK = true
	}

	b, _ := json.Marshal(res)
	fmt.Println(string(b))
}

func queryUDP4DNS(server string, timeout time.Duration) error {
	conn, err := net.DialTimeout("udp4", server, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Standard DNS A query for cloudflare.com (TxID=0x4242).
	query := []byte{
		0x42, 0x42, // ID
		0x01, 0x00, // Flags: standard query, RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT=0
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x00, // ARCOUNT=0
		10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e',
		3, 'c', 'o', 'm',
		0x00,       // root
		0x00, 0x01, // QTYPE=A
		0x00, 0x01, // QCLASS=IN
	}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 {
		return fmt.Errorf("short DNS reply (%d bytes)", n)
	}
	if binary.BigEndian.Uint16(buf[0:2]) != 0x4242 {
		return fmt.Errorf("DNS TxID mismatch")
	}
	return nil
}
