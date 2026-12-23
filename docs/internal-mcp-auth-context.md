# Internal MCP Auth-Context API

Language: English | [简体中文](zh-CN/internal-mcp-auth-context.md) | [日本語](ja/internal-mcp-auth-context.md)

The internal MCP auth-context endpoint lets the Yootun MCP deployment verify a TokenHub project API key over the network without logging in to the TokenHub console. It answers one question — "is this project API key currently valid, and which stored key does it belong to?" — and returns the verified key's ID so the caller can attribute usage to a known key.

The endpoint is a verification surface only. It performs no model authorization, no accounting, no session issuance, and no user or employee synchronization. Agents call the native gateway endpoints (`GET /v1/models`, `POST /v1/responses`, `POST /v1/chat/completions`) directly with the same project API key; this endpoint never replaces them.

## Endpoint

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `GET /api/internal/mcp/auth-context` | Project API key (Bearer) | Verify a project API key and return its stored Key ID |

## Request

Send the project API key the same way the model gateway accepts it. `Authorization: Bearer` is the canonical form; `x-api-key` and `x-goog-api-key` are accepted for compatibility with the gateway's key-transport rules.

```bash
curl -sS -D - -o /dev/null https://tokenhub.example.com/api/internal/mcp/auth-context \
  -H "Authorization: Bearer $TOKENHUB_API_KEY"
```

Credentials that are not project API keys are always rejected, including:

- Console login tokens (administrator sessions): valid on `/api/admin` surfaces, never accepted here.
- Analytics credentials (`tha_…`): valid on `/api/v1/analytics/token-costs`, never accepted here.
- Provider credentials or upstream keys: TokenHub never accepts them on any inbound surface.

Identity, employee, tenant, or user headers sent by the caller are ignored. The `X-Yootun-Key-Id` response value is always derived server-side from the verified key.

## Success response

| Field | Value |
| --- | --- |
| Status | `200 OK` |
| `X-Yootun-Key-Id` | The verified key's stored ID (for example `key_demo`): non-empty, at most 128 characters, no control characters, and never the key secret |
| `Cache-Control` | `no-store` |
| Body | `{"status":"ok"}` |

The Key ID is an identifier, not a secret. It is safe to log and to use for usage attribution, and it matches the ID shown in the administrator console and in token-cost analytics rows (`api_key_id`).

## Error responses

| Status | Code | Meaning |
| --- | --- | --- |
| `401` | `invalid_api_key` | No credential, a malformed `Authorization` header, an unknown key, or a credential that is not a project API key |
| `403` | `api_key_disabled` | Key is disabled or revoked (outside its rotation grace window), the client IP is outside the key's allowlist, or the backing project is not active |
| `403` | `api_key_expired` | Key has passed its expiry timestamp |
| `405` | `method_not_allowed` | Any method other than `GET` |
| `5xx` | `internal_error` | The verification service itself failed (for example, the persistence layer is unavailable); callers must treat this as "unknown", never as "invalid" |

Error bodies use the shared gateway error shape (`{"error":{"code","message","type"},"request_id"}`). Every response — success, error, and method fallback — carries `Cache-Control: no-store`, and the endpoint never redirects or returns a cacheable pseudo-success.

## Validity rules

The endpoint reuses the gateway's project key authentication path, so both surfaces share one set of rules:

- The presented secret must hash-match a stored project API key.
- Keys in `disabled` or `revoked` status are rejected, except a revoked key that is still inside its rotation grace window, which stays accepted until the window ends.
- When a key has an IP allowlist, the client IP must match it.
- An expired key is rejected even while otherwise active.
- The key's project must exist and be active.

Because the rules are shared, a key's verdict on this endpoint always matches its verdict on `GET /v1/models` and the inference endpoints at the same moment.

## Accounting and audit behavior

A successful verification updates the key's `last_used_at` display timestamp, exactly like any gateway request. It does not create usage records, does not appear in request logs, and does not consume quota. The presented secret is never logged or echoed by the endpoint.

## Deployment requirements

- The endpoint is served by the existing backend HTTP listener (default port `8080`); no new port, environment variable, volume, or migration is required.
- It is an internal surface. Expose it only to the network that hosts the Yootun MCP deployment — through a reverse-proxy allowlist, an internal ingress, or by not publishing the path publicly. The public gateway OpenAPI contract intentionally excludes it.
- Docker Compose, native release, and Kubernetes deployments all provide it unchanged, because it is part of the backend binary.
