//go:build windows

// File: internal/wfp/wfp_windows.go
// Purpose: Manages dynamic WFP (FWPM_SESSION_FLAG_DYNAMIC) leak-guard sessions and
// per-application permit/block filters via fwpuclnt.dll.

package wfp

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modfwpuclnt                 = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0         = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0        = modfwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0        = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0          = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0   = modfwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmGetAppIdFromFile0   = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0         = modfwpuclnt.NewProc("FwpmFreeMemory0")
)

// BlockAppOptions controls how per-application leak-guard filters are installed.
type BlockAppOptions struct {
	ExePath              string
	BlockV4              bool
	BlockV6              bool
	AllowLoopback        bool
	AllowedInterfaceLUID uint64
	Weight               uint8
}

// Manager manages a crash-safe dynamic WFP session and sublayer.
// All filters added through Manager are automatically removed by Windows if the process exits or crashes.
type Manager struct {
	engine      windows.Handle
	subLayerKey windows.GUID
	name        string

	mu        sync.Mutex
	filterIDs []uint64
	closed    bool
	closeOnce sync.Once
}

// IsAdmin reports whether the current process is running with elevated Administrator privileges.
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// GetAppIdFromFileName converts a Win32 executable path into the WFP FWP_BYTE_BLOB AppId payload.
func GetAppIdFromFileName(exePath string) ([]byte, error) {
	if exePath == "" {
		return nil, errors.New("empty executable path")
	}
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, fmt.Errorf("UTF16PtrFromString(%q): %w", exePath, err)
	}

	var blob *ByteBlob
	r1, _, _ := procFwpmGetAppIdFromFile0.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&blob)),
	)
	runtime.KeepAlive(pathPtr)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%q): error 0x%x", exePath, r1)
	}
	if blob == nil {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%q): returned nil blob", exePath)
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))

	if blob.Size == 0 || blob.Data == nil {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%q): empty appId blob", exePath)
	}
	out := make([]byte, blob.Size)
	copy(out, unsafe.Slice(blob.Data, blob.Size))
	return out, nil
}

// Open opens a dynamic WFP engine session and registers a dedicated sublayer.
func Open(name string) (*Manager, error) {
	if name == "" {
		name = "wfp-vpn"
	}
	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		return nil, fmt.Errorf("GenerateGUID(sublayer): %w", err)
	}
	sessionKey, err := windows.GenerateGUID()
	if err != nil {
		return nil, fmt.Errorf("GenerateGUID(session): %w", err)
	}

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	descPtr, err := windows.UTF16PtrFromString(name + " dynamic leak guard")
	if err != nil {
		return nil, err
	}

	sess := Session0{
		SessionKey: sessionKey,
		DisplayData: DisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags: fwpmSessionFlagDynamic,
	}

	var engine windows.Handle
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(rpcCAuthnDefault),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&sess)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0: error 0x%x (%s)", r1, windows.Errno(r1))
	}

	subLayer := SubLayer0{
		SubLayerKey: subLayerKey,
		DisplayData: DisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Weight: 0xFFFF,
	}
	r1, _, _ = procFwpmSubLayerAdd0.Call(
		uintptr(engine),
		uintptr(unsafe.Pointer(&subLayer)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&subLayer)
	if r1 != 0 {
		_, _, _ = procFwpmEngineClose0.Call(uintptr(engine))
		return nil, fmt.Errorf("FwpmSubLayerAdd0: error 0x%x (%s)", r1, windows.Errno(r1))
	}

	return &Manager{
		engine:      engine,
		subLayerKey: subLayerKey,
		name:        name,
	}, nil
}

// PermitApp installs high-priority ALE_AUTH_CONNECT permit filters for exePath on both IPv4 and IPv6.
func (m *Manager) PermitApp(exePath string, weight uint8) ([]uint64, error) {
	if weight == 0 {
		weight = 15
	}
	appID, err := GetAppIdFromFileName(exePath)
	if err != nil {
		return nil, err
	}

	var ids []uint64
	for _, layer := range []windows.GUID{LayerALEAuthConnectV4, LayerALEAuthConnectV6} {
		blob := ByteBlob{
			Size: uint32(len(appID)),
			Data: &appID[0],
		}
		conds := []FilterCondition0{
			{
				FieldKey:  ConditionALEAppID,
				MatchType: fwpMatchEqual,
				ConditionValue: ConditionValue0{
					Type:  fwpByteBlobType,
					Value: uintptr(unsafe.Pointer(&blob)),
				},
			},
		}
		id, err := m.addFilter(m.name+" permit", layer, fwpActionPermit, weight, conds, appID, &blob)
		if err != nil {
			for _, prev := range ids {
				_ = m.DeleteFilter(prev)
			}
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// BlockApp installs ALE_AUTH_CONNECT block filters for opts.ExePath on IPv4 and/or IPv6.
// When AllowedInterfaceLUID is set, traffic on that interface is allowed while leaks elsewhere are blocked.
func (m *Manager) BlockApp(opts BlockAppOptions) ([]uint64, error) {
	if !opts.BlockV4 && !opts.BlockV6 {
		return nil, errors.New("BlockApp: at least one of BlockV4 or BlockV6 must be true")
	}
	weight := opts.Weight
	if weight == 0 {
		weight = 5
	}

	appID, err := GetAppIdFromFileName(opts.ExePath)
	if err != nil {
		return nil, err
	}

	var layers []windows.GUID
	if opts.BlockV4 {
		layers = append(layers, LayerALEAuthConnectV4)
	}
	if opts.BlockV6 {
		layers = append(layers, LayerALEAuthConnectV6)
	}

	var ids []uint64
	for _, layer := range layers {
		blob := ByteBlob{
			Size: uint32(len(appID)),
			Data: &appID[0],
		}
		conds := []FilterCondition0{
			{
				FieldKey:  ConditionALEAppID,
				MatchType: fwpMatchEqual,
				ConditionValue: ConditionValue0{
					Type:  fwpByteBlobType,
					Value: uintptr(unsafe.Pointer(&blob)),
				},
			},
		}
		if opts.AllowLoopback {
			conds = append(conds, FilterCondition0{
				FieldKey:  ConditionFlags,
				MatchType: fwpMatchFlagsNoneSet,
				ConditionValue: ConditionValue0{
					Type:  fwpUint32,
					Value: uintptr(fwpConditionFlagIsLoopback),
				},
			})
		}
		var luidCopy uint64
		if opts.AllowedInterfaceLUID != 0 {
			luidCopy = opts.AllowedInterfaceLUID
			conds = append(conds, FilterCondition0{
				FieldKey:  ConditionIPLocalInterface,
				MatchType: fwpMatchNotEqual,
				ConditionValue: ConditionValue0{
					Type:  fwpUint64,
					Value: uintptr(unsafe.Pointer(&luidCopy)),
				},
			})
		}

		id, err := m.addFilter(m.name+" block", layer, fwpActionBlock, weight, conds, appID, &blob, &luidCopy)
		if err != nil {
			for _, prev := range ids {
				_ = m.DeleteFilter(prev)
			}
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (m *Manager) addFilter(
	filterName string,
	layer windows.GUID,
	actionType uint32,
	weight uint8,
	conds []FilterCondition0,
	keepAliveRefs ...any,
) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("wfp manager is closed")
	}

	filterKey, err := windows.GenerateGUID()
	if err != nil {
		return 0, err
	}
	namePtr, err := windows.UTF16PtrFromString(filterName)
	if err != nil {
		return 0, err
	}

	var condPtr *FilterCondition0
	if len(conds) > 0 {
		condPtr = &conds[0]
	}

	filter := Filter0{
		FilterKey: filterKey,
		DisplayData: DisplayData0{
			Name: namePtr,
		},
		LayerKey:    layer,
		SubLayerKey: m.subLayerKey,
		Weight: Value0{
			Type:  fwpUint8,
			Value: uintptr(weight),
		},
		NumFilterConditions: uint32(len(conds)),
		FilterCondition:     condPtr,
		Action: Action0{
			Type: actionType,
		},
	}

	var filterID uint64
	r1, _, _ := procFwpmFilterAdd0.Call(
		uintptr(m.engine),
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(&filter)
	runtime.KeepAlive(keepAliveRefs)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmFilterAdd0: error 0x%x (%s)", r1, windows.Errno(r1))
	}

	m.filterIDs = append(m.filterIDs, filterID)
	return filterID, nil
}

// DeleteFilter removes a specific dynamic filter by its runtime filter ID.
func (m *Manager) DeleteFilter(id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	r1, _, _ := procFwpmFilterDeleteById0.Call(uintptr(m.engine), uintptr(id))
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterDeleteById0(%d): error 0x%x (%s)", id, r1, windows.Errno(r1))
	}
	filtered := m.filterIDs[:0]
	for _, existing := range m.filterIDs {
		if existing != id {
			filtered = append(filtered, existing)
		}
	}
	m.filterIDs = filtered
	return nil
}

// FilterIDs returns a copy of all currently tracked filter IDs.
func (m *Manager) FilterIDs() []uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]uint64, len(m.filterIDs))
	copy(out, m.filterIDs)
	return out
}

// Close closes the dynamic WFP session, automatically removing the sublayer and all dynamic filters.
func (m *Manager) Close() error {
	var closeErr error
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		engine := m.engine
		m.engine = 0
		m.filterIDs = nil
		m.mu.Unlock()

		if engine != 0 {
			r1, _, _ := procFwpmEngineClose0.Call(uintptr(engine))
			if r1 != 0 {
				closeErr = fmt.Errorf("FwpmEngineClose0: error 0x%x (%s)", r1, windows.Errno(r1))
			}
		}
	})
	return closeErr
}
