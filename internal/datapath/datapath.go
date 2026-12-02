// File: internal/datapath/datapath.go
// Purpose: Defines shared datapath abstractions (FlowKey, ProcessClassifier, Backend, and
// BackendStats) shared by Mode A (Wintun) and Mode B (WinDivert).

package datapath

import (
	"context"
	"net/netip"
)

// FlowKey uniquely identifies a 5-tuple network flow for both IPv4 and IPv6.
type FlowKey struct {
	IsIPv6  bool
	Proto   uint8
	SrcAddr netip.Addr
	SrcPort uint16
	DstAddr netip.Addr
	DstPort uint16
}

// ProcessClassifier decouples datapath backends from concrete process/flow lookup implementations.
type ProcessClassifier interface {
	LookupPID(key FlowKey) (uint32, bool)
	MatchPID(pid uint32) bool
	TargetPaths() []string
}

// BackendStats reports packet counters for an active datapath backend.
type BackendStats struct {
	TunneledPackets uint64
	BypassedPackets uint64
	DroppedPackets  uint64
	DNSRedirected   uint64
}

// Backend defines the pluggable packet interception / routing engine interface
// implemented by Wintun (Mode A), WinDivert (Mode B), and optional custom WFP drivers.
type Backend interface {
	Name() string
	Start(ctx context.Context) error
	Stats() BackendStats
	Close() error
}
