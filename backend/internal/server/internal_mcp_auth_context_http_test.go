package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The internal MCP auth-context endpoint must share the gateway's project API
// key validity rules exactly. Every scenario below drives the internal endpoint
// against the same MemoryStore-backed rules the native gateway endpoints use,
// so the shared behavior stays observable rather than assumed.

func newInternalMCPAuthContextServer(t *testing.T) (*GormStore, http.Handler) {
	t.Helper()
	store := NewMemoryStore()
	store.CreateProject(Project{ID: "prj_mcp", Name: "MCP Auth Context", Status: StatusActive})
	return store, New(store).Handler()
}

func internalMCPAuthContextCall(handler http.Handler, secret string, remoteAddr string, extraHeaders map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/internal/mcp/auth-context", nil)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if secret != "" {
		req.Header.Set("authorization", "Bearer "+secret)
	}
	for name, value := range extraHeaders {
		req.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func internalMCPAuthContextErrorCode(t *testing.T, body string) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("auth-context error body is not JSON: %v (%s)", err, body)
	}
	return payload.Error.Code
}

func createAuthContextKey(t *testing.T, store *GormStore, name string, secret string, mutate func(*APIKey)) APIKey {
	t.Helper()
	key := APIKey{Name: name, Status: StatusActive}
	if mutate != nil {
		mutate(&key)
	}
	created, _, err := store.CreateAPIKey("prj_mcp", key, secret)
	if err != nil {
		t.Fatalf("create api key %s: %v", name, err)
	}
	return created
}

func TestInternalMCPAuthContextAcceptsValidProjectAPIKey(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	key := createAuthContextKey(t, store, "MCP Gateway Key", "thk_mcp_valid", nil)

	response := internalMCPAuthContextCall(handler, "thk_mcp_valid", "", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("X-Yootun-Key-Id"); got != key.ID {
		t.Fatalf("X-Yootun-Key-Id=%q want verified key id %q", got, key.ID)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if contentType := response.Header().Get("Content-Type"); !strings.Contains(contentType, "application/json") {
		t.Fatalf("content-type=%q", contentType)
	}
	if body := strings.TrimSpace(response.Body.String()); body != `{"status":"ok"}` {
		t.Fatalf("body=%s", body)
	}
	if strings.Contains(response.Body.String(), "thk_mcp_valid") {
		t.Fatal("response must never echo the presented key secret")
	}

	// The gateway's alternative key transports authenticate the same way.
	altHeader := httptest.NewRequest(http.MethodGet, "/api/internal/mcp/auth-context", nil)
	altHeader.Header.Set("x-api-key", "thk_mcp_valid")
	altRecorder := httptest.NewRecorder()
	handler.ServeHTTP(altRecorder, altHeader)
	if altRecorder.Code != http.StatusOK {
		t.Fatalf("x-api-key transport status=%d body=%s", altRecorder.Code, altRecorder.Body.String())
	}
	if got := altRecorder.Header().Get("X-Yootun-Key-Id"); got != key.ID {
		t.Fatalf("x-api-key transport X-Yootun-Key-Id=%q want %q", got, key.ID)
	}
}

func TestInternalMCPAuthContextRejectsMissingAndMalformedCredentials(t *testing.T) {
	_, handler := newInternalMCPAuthContextServer(t)

	cases := []struct {
		name        string
		authHeader  string
		wantErrCode string
	}{
		{name: "missing credential", authHeader: "", wantErrCode: "invalid_api_key"},
		{name: "unknown key", authHeader: "Bearer thk_mcp_unknown", wantErrCode: "invalid_api_key"},
		{name: "wrong scheme", authHeader: "Basic dXNlcjpwYXNz", wantErrCode: "invalid_api_key"},
		{name: "raw header without bearer prefix", authHeader: "thk_mcp_valid", wantErrCode: "invalid_api_key"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/internal/mcp/auth-context", nil)
			if testCase.authHeader != "" {
				req.Header.Set("authorization", testCase.authHeader)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			if code := internalMCPAuthContextErrorCode(t, recorder.Body.String()); code != testCase.wantErrCode {
				t.Fatalf("error code=%q want %q", code, testCase.wantErrCode)
			}
			if got := recorder.Header().Get("X-Yootun-Key-Id"); got != "" {
				t.Fatalf("rejected request must not carry X-Yootun-Key-Id, got %q", got)
			}
			if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control=%q want no-store", got)
			}
		})
	}
}

func TestInternalMCPAuthContextRejectsConsoleSessionTokenAsBusinessKey(t *testing.T) {
	_, handler := newInternalMCPAuthContextServer(t)

	// Prove the console token is a valid administrator session on its own
	// surface before proving the internal endpoint refuses it as a key.
	adminCheck := httptest.NewRequest(http.MethodGet, "/api/admin/auth/me", nil)
	adminCheck.Header.Set("authorization", "Bearer dev_admin_token")
	adminRecorder := httptest.NewRecorder()
	handler.ServeHTTP(adminRecorder, adminCheck)
	if adminRecorder.Code != http.StatusOK {
		t.Fatalf("admin session token failed its own surface: status=%d body=%s", adminRecorder.Code, adminRecorder.Body.String())
	}

	response := internalMCPAuthContextCall(handler, "dev_admin_token", "", nil)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("console token accepted as business key: status=%d body=%s", response.Code, response.Body.String())
	}
	if code := internalMCPAuthContextErrorCode(t, response.Body.String()); code != "invalid_api_key" {
		t.Fatalf("error code=%q want invalid_api_key", code)
	}
}

func TestInternalMCPAuthContextRejectsAnalyticsCredential(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	_, token, err := store.CreateAnalyticsCredential(AnalyticsCredential{
		Name:      "cost-agent",
		ScopeType: AnalyticsScopeProject,
		ProjectID: "prj_mcp",
	}, "")
	if err != nil {
		t.Fatalf("create analytics credential: %v", err)
	}
	if token == "" {
		t.Fatal("expected a non-empty analytics token")
	}

	response := internalMCPAuthContextCall(handler, token, "", nil)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("analytics credential accepted as project key: status=%d body=%s", response.Code, response.Body.String())
	}
	if code := internalMCPAuthContextErrorCode(t, response.Body.String()); code != "invalid_api_key" {
		t.Fatalf("error code=%q want invalid_api_key", code)
	}
}

func TestInternalMCPAuthContextFollowsKeyLifecycle(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)

	disabled := createAuthContextKey(t, store, "disabled", "thk_mcp_disabled", nil)
	if _, err := store.UpdateAPIKey(disabled.ID, APIKey{Status: StatusDisabled}); err != nil {
		t.Fatalf("disable key: %v", err)
	}

	past := time.Now().UTC().Add(-time.Hour)
	expired := createAuthContextKey(t, store, "expired", "thk_mcp_expired", nil)
	if _, err := store.UpdateAPIKey(expired.ID, APIKey{ExpiresAt: &past}); err != nil {
		t.Fatalf("expire key: %v", err)
	}

	rotated := createAuthContextKey(t, store, "rotated", "thk_mcp_rotated", nil)
	if _, _, err := store.RotateAPIKey(rotated.ID, nil); err != nil {
		t.Fatalf("rotate key: %v", err)
	}

	cases := []struct {
		name        string
		secret      string
		wantStatus  int
		wantErrCode string
	}{
		{name: "disabled key", secret: "thk_mcp_disabled", wantStatus: http.StatusForbidden, wantErrCode: "api_key_disabled"},
		{name: "expired key", secret: "thk_mcp_expired", wantStatus: http.StatusForbidden, wantErrCode: "api_key_expired"},
		{name: "revoked key past grace", secret: "thk_mcp_rotated", wantStatus: http.StatusForbidden, wantErrCode: "api_key_disabled"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			response := internalMCPAuthContextCall(handler, testCase.secret, "", nil)
			if response.Code != testCase.wantStatus {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if code := internalMCPAuthContextErrorCode(t, response.Body.String()); code != testCase.wantErrCode {
				t.Fatalf("error code=%q want %q", code, testCase.wantErrCode)
			}
			if got := response.Header().Get("X-Yootun-Key-Id"); got != "" {
				t.Fatalf("rejected request must not carry X-Yootun-Key-Id, got %q", got)
			}
			if got := response.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control=%q want no-store", got)
			}
		})
	}
}

func TestInternalMCPAuthContextKeepsRotationGraceBehavior(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	key := createAuthContextKey(t, store, "grace", "thk_mcp_grace", nil)

	// Rotating with a future grace window keeps the old key acceptable until the
	// window ends, exactly like the native gateway endpoints.
	future := time.Now().UTC().Add(24 * time.Hour)
	if _, _, err := store.RotateAPIKey(key.ID, &future); err != nil {
		t.Fatalf("rotate with future grace: %v", err)
	}
	if _, err := store.UpdateAPIKey(key.ID, APIKey{Status: StatusRevoked}); err != nil {
		t.Fatalf("revoke rotated key: %v", err)
	}

	withinGrace := internalMCPAuthContextCall(handler, "thk_mcp_grace", "", nil)
	if withinGrace.Code != http.StatusOK {
		t.Fatalf("revoked key within grace status=%d body=%s", withinGrace.Code, withinGrace.Body.String())
	}
	if got := withinGrace.Header().Get("X-Yootun-Key-Id"); got != key.ID {
		t.Fatalf("X-Yootun-Key-Id=%q want %q", got, key.ID)
	}
}

func TestInternalMCPAuthContextEnforcesIPAllowlist(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	key := createAuthContextKey(t, store, "ip-bound", "thk_mcp_ipbound", func(key *APIKey) {
		key.IPAllowlist = []string{"10.0.0.0/8"}
	})

	allowed := internalMCPAuthContextCall(handler, "thk_mcp_ipbound", "10.1.2.3:8443", nil)
	if allowed.Code != http.StatusOK {
		t.Fatalf("allowlisted client status=%d body=%s", allowed.Code, allowed.Body.String())
	}
	if got := allowed.Header().Get("X-Yootun-Key-Id"); got != key.ID {
		t.Fatalf("X-Yootun-Key-Id=%q want %q", got, key.ID)
	}

	denied := internalMCPAuthContextCall(handler, "thk_mcp_ipbound", "203.0.113.9:8443", nil)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("non-allowlisted client status=%d body=%s", denied.Code, denied.Body.String())
	}
	if code := internalMCPAuthContextErrorCode(t, denied.Body.String()); code != "api_key_disabled" {
		t.Fatalf("error code=%q want api_key_disabled", code)
	}
}

func TestInternalMCPAuthContextRejectsInactiveProjectKey(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	store.CreateProject(Project{ID: "prj_mcp_disabled", Name: "Disabled Project", Status: StatusDisabled})
	if _, _, err := store.CreateAPIKey("prj_mcp_disabled", APIKey{Name: "suspended-key", Status: StatusActive}, "thk_mcp_suspended"); err != nil {
		t.Fatalf("create key on disabled project: %v", err)
	}

	response := internalMCPAuthContextCall(handler, "thk_mcp_suspended", "", nil)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if code := internalMCPAuthContextErrorCode(t, response.Body.String()); code != "api_key_disabled" {
		t.Fatalf("error code=%q want api_key_disabled", code)
	}
}

func TestInternalMCPAuthContextIgnoresCallerSuppliedIdentityHeaders(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	key := createAuthContextKey(t, store, "verified", "thk_mcp_valid", nil)
	forge := map[string]string{
		"X-Yootun-Key-Id": "key_forged",
		"X-Employee-Id":   "emp_1",
		"X-Tenant-Id":     "tenant_1",
		"X-User-Id":       "usr_1",
	}

	// Forged identity headers cannot make an invalid key pass.
	rejected := internalMCPAuthContextCall(handler, "thk_mcp_unknown", "", forge)
	if rejected.Code != http.StatusUnauthorized {
		t.Fatalf("forged headers changed an invalid key into status=%d", rejected.Code)
	}
	if got := rejected.Header().Get("X-Yootun-Key-Id"); got != "" {
		t.Fatalf("rejected response must not carry X-Yootun-Key-Id, got %q", got)
	}

	// Forged identity headers cannot override the server-verified key id.
	accepted := internalMCPAuthContextCall(handler, "thk_mcp_valid", "", forge)
	if accepted.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", accepted.Code, accepted.Body.String())
	}
	if got := accepted.Header().Get("X-Yootun-Key-Id"); got != key.ID {
		t.Fatalf("X-Yootun-Key-Id=%q want server-verified %q", got, key.ID)
	}
}

func TestInternalMCPAuthContextNeverEchoesPresentedSecret(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	createAuthContextKey(t, store, "echo", "thk_mcp_echo_secret_value", nil)

	for _, secret := range []string{"thk_mcp_echo_secret_value", "thk_mcp_wrong_secret_value"} {
		response := internalMCPAuthContextCall(handler, secret, "", nil)
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("response body echoed the presented secret")
		}
		for name := range response.Header() {
			if strings.EqualFold(name, "authorization") {
				t.Fatal("response must not carry an Authorization header")
			}
			if name == "X-Yootun-Key-Id" && response.Code != http.StatusOK {
				t.Fatal("rejected response must not carry X-Yootun-Key-Id")
			}
		}
	}
}

func TestInternalMCPAuthContextMethodRestrictions(t *testing.T) {
	_, handler := newInternalMCPAuthContextServer(t)

	post := httptest.NewRequest(http.MethodPost, "/api/internal/mcp/auth-context", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, post)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status=%d", recorder.Code)
	}
	if got := recorder.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow=%q want GET", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}

	head := httptest.NewRequest(http.MethodHead, "/api/internal/mcp/auth-context", nil)
	headRecorder := httptest.NewRecorder()
	handler.ServeHTTP(headRecorder, head)
	if headRecorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD status=%d", headRecorder.Code)
	}
}

func TestInternalMCPAuthContextMatchesNativeGatewayAuthentication(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	createAuthContextKey(t, store, "shared", "thk_mcp_shared", nil)

	call := func(path string, secret string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if secret != "" {
			req.Header.Set("authorization", "Bearer "+secret)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder.Code
	}

	if got := call("/api/internal/mcp/auth-context", "thk_mcp_shared"); got != http.StatusOK {
		t.Fatalf("auth-context valid key status=%d", got)
	}
	if got := call("/v1/models", "thk_mcp_shared"); got != http.StatusOK {
		t.Fatalf("/v1/models valid key status=%d", got)
	}

	var sharedID string
	for _, key := range store.ListProjectKeys("prj_mcp") {
		if key.Name == "shared" {
			sharedID = key.ID
		}
	}
	if sharedID == "" {
		t.Fatal("shared key not found")
	}
	if _, err := store.UpdateAPIKey(sharedID, APIKey{Status: StatusDisabled}); err != nil {
		t.Fatalf("disable shared key: %v", err)
	}

	if got := call("/api/internal/mcp/auth-context", "thk_mcp_shared"); got != http.StatusForbidden {
		t.Fatalf("auth-context disabled key status=%d want 403", got)
	}
	if got := call("/v1/models", "thk_mcp_shared"); got != http.StatusForbidden {
		t.Fatalf("/v1/models disabled key status=%d want 403", got)
	}
}

func TestInternalMCPAuthContextRefreshesLastUsedAt(t *testing.T) {
	store, handler := newInternalMCPAuthContextServer(t)
	key := createAuthContextKey(t, store, "last-used", "thk_mcp_lastused", nil)

	response := internalMCPAuthContextCall(handler, "thk_mcp_lastused", "", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	// ValidateAPIKey marks the returned copy as just used and persists the
	// display timestamp; the internal endpoint must keep that native behavior.
	persisted, ok := store.GetAPIKey(key.ID)
	if !ok {
		t.Fatalf("key %s not found", key.ID)
	}
	if persisted.LastUsedAt == nil {
		t.Fatal("last_used_at was not refreshed by the internal endpoint")
	}
}
