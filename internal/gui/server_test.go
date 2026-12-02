//go:build windows

// File: internal/gui/server_test.go
// Purpose: Unit tests verifying GUI API token authentication (401/200), process
// listing, config loading, and status JSON endpoints.

package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/local/wfp-vpn/internal/engine"
)

func TestGUIServerAuthAndEndpoints(t *testing.T) {
	eng := engine.New()
	srv, err := NewServer(eng, `configs\wg.conf.example`)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Unauthenticated API call must return 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	recNoAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recNoAuth.Code)
	}

	// Embedded UI index should load cleanly.
	reqIndex := httptest.NewRequest(http.MethodGet, "/", nil)
	recIndex := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recIndex, reqIndex)
	if recIndex.Code != http.StatusOK || !strings.Contains(recIndex.Body.String(), "WfpVPN") {
		t.Fatalf("unexpected index response: code=%d", recIndex.Code)
	}

	// Authenticated /api/status must return stopped state JSON.
	reqStatus := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqStatus.Header.Set("X-WfpVPN-Token", srv.Token())
	recStatus := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", recStatus.Code)
	}
	var st engine.StatusSnapshot
	if err := json.Unmarshal(recStatus.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	if st.State != "stopped" {
		t.Fatalf("expected state=stopped, got %q", st.State)
	}

	// Authenticated /api/processes must return JSON process array.
	reqProcs := httptest.NewRequest(http.MethodGet, "/api/processes", nil)
	reqProcs.Header.Set("X-WfpVPN-Token", srv.Token())
	recProcs := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recProcs, reqProcs)
	if recProcs.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/processes, got %d", recProcs.Code)
	}
}
