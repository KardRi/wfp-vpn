//go:build windows

// File: internal/classifier/matcher.go
// Purpose: Classifies PIDs against configured full paths, executable names, or pid:<N>
// targets with short-TTL caching, self-PID exclusion, and optional child tracking.

package classifier

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MatcherConfig configures how processes are matched against target application rules.
type MatcherConfig struct {
	Targets       []string
	MatchChildren bool
	ExcludeSelf   bool
	CacheTTL      time.Duration
}

type cachedProcEntry struct {
	info      ProcessInfo
	matched   bool
	expiresAt time.Time
}

// AppMatcher classifies Windows PIDs against configured target executables with short-TTL caching.
type AppMatcher struct {
	selfPID       uint32
	excludeSelf   bool
	matchChildren bool
	cacheTTL      time.Duration

	targetPaths map[string]struct{}
	targetNames map[string]struct{}
	targetPIDs  map[uint32]struct{}

	mu           sync.RWMutex
	cache        map[uint32]cachedProcEntry
	parentMap    map[uint32]uint32
	parentExpiry time.Time
}

// NewAppMatcher builds a thread-safe AppMatcher from cfg.
// ExcludeSelf defaults to true when cfg is zero-initialized? Callers wanting self-exclusion
// should set ExcludeSelf: true explicitly (or use DefaultMatcherConfig).
func NewAppMatcher(cfg MatcherConfig) *AppMatcher {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = 2 * time.Second
	}
	m := &AppMatcher{
		selfPID:       uint32(os.Getpid()),
		excludeSelf:   cfg.ExcludeSelf,
		matchChildren: cfg.MatchChildren,
		cacheTTL:      ttl,
		targetPaths:   make(map[string]struct{}),
		targetNames:   make(map[string]struct{}),
		targetPIDs:    make(map[uint32]struct{}),
		cache:         make(map[uint32]cachedProcEntry),
	}
	for _, raw := range cfg.Targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(t), "pid:") {
			if v, err := strconv.ParseUint(strings.TrimSpace(t[4:]), 10, 32); err == nil && v > 0 {
				m.targetPIDs[uint32(v)] = struct{}{}
			}
			continue
		}
		if strings.ContainsAny(t, `\/`) {
			m.targetPaths[normalizeExePath(t)] = struct{}{}
		} else {
			m.targetNames[strings.ToLower(filepath.Base(t))] = struct{}{}
		}
	}
	return m
}

// SelfPID returns the current VPN process ID.
func (m *AppMatcher) SelfPID() uint32 {
	return m.selfPID
}

// TargetPaths returns sorted normalized full executable path rules.
func (m *AppMatcher) TargetPaths() []string {
	out := make([]string, 0, len(m.targetPaths))
	for p := range m.targetPaths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// TargetNames returns sorted lowercase executable basename rules.
func (m *AppMatcher) TargetNames() []string {
	out := make([]string, 0, len(m.targetNames))
	for n := range m.targetNames {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// MatchPID resolves pid to ProcessInfo and reports whether it matches the target rules.
func (m *AppMatcher) MatchPID(pid uint32) (bool, ProcessInfo) {
	if m.excludeSelf && pid == m.selfPID {
		info, _ := m.resolveUncached(pid)
		return false, info
	}

	now := time.Now()
	m.mu.RLock()
	if entry, ok := m.cache[pid]; ok && now.Before(entry.expiresAt) {
		m.mu.RUnlock()
		return entry.matched, entry.info
	}
	m.mu.RUnlock()

	info, _ := m.resolveUncached(pid)
	matched := m.matchesDirect(info)

	if !matched && m.matchChildren && pid > 4 {
		matched = m.matchesAncestor(pid, now)
	}

	m.mu.Lock()
	m.cache[pid] = cachedProcEntry{
		info:      info,
		matched:   matched,
		expiresAt: now.Add(m.cacheTTL),
	}
	m.mu.Unlock()

	return matched, info
}

func (m *AppMatcher) resolveUncached(pid uint32) (ProcessInfo, error) {
	exePath, err := QueryProcessExePath(pid)
	info := ProcessInfo{
		PID:      pid,
		ExePath:  exePath,
		BaseName: exeBaseName(exePath),
	}
	return info, err
}

func (m *AppMatcher) matchesDirect(info ProcessInfo) bool {
	if len(m.targetPaths) == 0 && len(m.targetNames) == 0 && len(m.targetPIDs) == 0 {
		return false
	}
	if _, ok := m.targetPIDs[info.PID]; ok {
		return true
	}
	if info.ExePath != "" {
		if _, ok := m.targetPaths[normalizeExePath(info.ExePath)]; ok {
			return true
		}
	}
	if info.BaseName != "" {
		if _, ok := m.targetNames[info.BaseName]; ok {
			return true
		}
	}
	return false
}

func (m *AppMatcher) getParentMap(now time.Time) map[uint32]uint32 {
	m.mu.RLock()
	if m.parentMap != nil && now.Before(m.parentExpiry) {
		pm := m.parentMap
		m.mu.RUnlock()
		return pm
	}
	m.mu.RUnlock()

	snap, err := SnapshotParentPIDs()
	if err != nil {
		return nil
	}

	m.mu.Lock()
	m.parentMap = snap
	m.parentExpiry = now.Add(m.cacheTTL)
	m.mu.Unlock()
	return snap
}

func (m *AppMatcher) matchesAncestor(pid uint32, now time.Time) bool {
	parents := m.getParentMap(now)
	if len(parents) == 0 {
		return false
	}

	visited := map[uint32]struct{}{pid: {}}
	cur := pid
	for depth := 0; depth < 8; depth++ {
		ppid, ok := parents[cur]
		if !ok || ppid == 0 || ppid == 4 {
			return false
		}
		if _, seen := visited[ppid]; seen {
			return false
		}
		visited[ppid] = struct{}{}
		if m.excludeSelf && ppid == m.selfPID {
			return false
		}
		if _, ok := m.targetPIDs[ppid]; ok {
			return true
		}
		pinfo, err := m.resolveUncached(ppid)
		if err == nil && m.matchesDirect(pinfo) {
			return true
		}
		cur = ppid
	}
	return false
}
