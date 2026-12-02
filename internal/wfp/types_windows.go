//go:build windows

// File: internal/wfp/types_windows.go
// Purpose: Defines Windows SDK amd64 GUIDs, enums, and exact binary struct layouts for
// user-mode Windows Filtering Platform (fwpmtypes.h / fwptypes.h) syscalls.

package wfp

import "golang.org/x/sys/windows"

// Verified Windows SDK 10.0.26100.0 WFP Layer & Condition GUIDs (fwpmu.h).
var (
	// FWPM_LAYER_ALE_AUTH_CONNECT_V4: c38d57d1-05a7-4c33-904f-7fbceee60e82
	LayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}

	// FWPM_LAYER_ALE_AUTH_CONNECT_V6: 4a72393b-319f-44bc-84c3-ba54dcb3b6b4
	LayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}

	// FWPM_CONDITION_ALE_APP_ID: d78e1e87-8644-4ea5-9437-d809ecefc971
	ConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}

	// FWPM_CONDITION_IP_LOCAL_INTERFACE: 4cd62a49-59c3-4969-b7f3-bda5d32890a4
	ConditionIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49,
		Data2: 0x59c3,
		Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}

	// FWPM_CONDITION_IP_REMOTE_ADDRESS: b235ae9a-1d64-49b8-a44c-5ff3d9095045
	ConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}

	// FWPM_CONDITION_IP_REMOTE_PORT: c35a604d-d22b-4e1a-91b4-68f674ee674b
	ConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}

	// FWPM_CONDITION_IP_PROTOCOL: 3971ef2b-623e-4f9a-8cb1-6e79b806b9a7
	ConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}

	// FWPM_CONDITION_FLAGS: 632ce23b-5167-435c-86d7-e903684aa80c
	ConditionFlags = windows.GUID{
		Data1: 0x632ce23b,
		Data2: 0x5167,
		Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
)

const (
	fwpEmpty = iota
	fwpUint8
	fwpUint16
	fwpUint32
	fwpUint64
	fwpInt8
	fwpInt16
	fwpInt32
	fwpInt64
	fwpFloat
	fwpDouble
	fwpByteArray16Type
	fwpByteBlobType // 12
	fwpSID          // 13
)

const (
	rpcCAuthnDefault = 0xffffffff

	fwpmSessionFlagDynamic = 0x00000001

	fwpMatchEqual        = 0
	fwpMatchFlagsNoneSet = 8
	fwpMatchNotEqual     = 10

	fwpConditionFlagIsLoopback = 0x00000001

	fwpActionBlock  = 0x00001001
	fwpActionPermit = 0x00001002
)

// DisplayData0 matches FWPM_DISPLAY_DATA0 (16 bytes on amd64).
type DisplayData0 struct {
	Name        *uint16
	Description *uint16
}

// ByteBlob matches FWP_BYTE_BLOB (16 bytes on amd64).
type ByteBlob struct {
	Size uint32
	Data *byte
}

// Value0 matches FWP_VALUE0 (16 bytes on amd64).
type Value0 struct {
	Type  uint32
	Value uintptr
}

// ConditionValue0 matches FWP_CONDITION_VALUE0 (16 bytes on amd64).
type ConditionValue0 struct {
	Type  uint32
	Value uintptr
}

// Session0 matches FWPM_SESSION0 (72 bytes on amd64).
type Session0 struct {
	SessionKey           windows.GUID
	DisplayData          DisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  uintptr
	Username             *uint16
	KernelMode           int32
}

// SubLayer0 matches FWPM_SUBLAYER0 (72 bytes on amd64).
type SubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  DisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData ByteBlob
	Weight       uint16
}

// Action0 matches FWPM_ACTION0 (20 bytes on amd64).
type Action0 struct {
	Type       uint32
	FilterType windows.GUID
}

// FilterCondition0 matches FWPM_FILTER_CONDITION0 (40 bytes on amd64).
type FilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue ConditionValue0
}

// Filter0 matches FWPM_FILTER0 (200 bytes on amd64).
// RawContext uses [2]uint64 instead of windows.GUID to preserve 8-byte alignment at offset 152.
type Filter0 struct {
	FilterKey           windows.GUID
	DisplayData         DisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        ByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              Value0
	NumFilterConditions uint32
	FilterCondition     *FilterCondition0
	Action              Action0
	RawContext          [2]uint64
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     Value0
}
