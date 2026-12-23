package server

import (
	"net/http"
	"strings"
)

// The internal MCP auth-context endpoint is the cross-service contract through
// which the Yootun MCP deployment verifies a TokenHub project API key without
// logging in to the console. It reuses the gateway's own project key
// authentication (Server.authenticate) so both surfaces share one set of
// validity rules: key status, rotation grace, IP allowlist, expiry, and the
// backing project's active state. Console session tokens never validate here
// because ValidateAPIKey only matches hashed project API keys.
//
// The endpoint answers with the verified key's ID in the X-Yootun-Key-Id
// response header. That header value is server-derived: identity, employee, or
// tenant headers sent by the caller are never trusted or echoed. The endpoint
// performs no accounting, request logging, or model authorization, and it must
// never redirect, cache, or echo the presented secret.

const (
	internalMCPAuthContextKeyIDHeader = "X-Yootun-Key-Id"
	// The cross-service contract caps the header value at 128 characters and
	// forbids control characters. TokenHub key IDs (key_ plus base64url) stay
	// far below the cap; the bound guards against future store changes turning
	// the header into something a caller cannot rely on.
	internalMCPAuthContextMaxKeyIDLength = 128
)

func (s *Server) handleInternalMCPAuthContext(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("cache-control", "no-store")
	_, key, err := s.authenticate(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	keyID := strings.TrimSpace(key.ID)
	if !validInternalMCPAuthContextKeyID(keyID) {
		// Verification succeeded but the verified key identity is unusable.
		// Reporting success would hand callers a header-less 200, so fail the
		// request as an internal verification error instead.
		writeError(w, r, NewHTTPError(http.StatusInternalServerError, "internal_auth_context_error", "Verified API key identity is unavailable"))
		return
	}
	w.Header().Set(internalMCPAuthContextKeyIDHeader, keyID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// validInternalMCPAuthContextKeyID enforces the cross-service header contract:
// non-empty, at most 128 characters, and free of control characters.
func validInternalMCPAuthContextKeyID(value string) bool {
	if value == "" || len(value) > internalMCPAuthContextMaxKeyIDLength {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// internalMCPAuthContextMethodNotAllowed mirrors jsonMethodNotAllowed and adds
// the no-store header so no method-fallback answer is cacheable either.
func internalMCPAuthContextMethodNotAllowed(allowedMethod string) http.HandlerFunc {
	reject := jsonMethodNotAllowed(allowedMethod)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cache-control", "no-store")
		reject(w, r)
	}
}

func (s *Server) registerInternalMCPAuthContextRoute() {
	s.registerSingleMethodRoute(http.MethodGet, "/api/internal/mcp/auth-context", s.handleInternalMCPAuthContext, internalMCPAuthContextMethodNotAllowed(http.MethodGet))
}
