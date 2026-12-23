# 内部 MCP 认证上下文 API

Language: [English](../internal-mcp-auth-context.md) | 简体中文 | [日本語](../ja/internal-mcp-auth-context.md)

内部 MCP 认证上下文端点让 Yootun MCP 部署可以在网络上验证 TokenHub 项目 API Key，而无需登录 TokenHub 控制台。它只回答一个问题——"这个项目 API Key 当前是否有效，属于哪一条已存储的 Key？"——并返回验证通过的 Key ID，供调用方把用量归因到已知 Key。

该端点只做验证。它不做模型授权、不记账、不发会话、不做用户或员工同步。Agent 使用同一个项目 API Key 直接调用原生网关端点（`GET /v1/models`、`POST /v1/responses`、`POST /v1/chat/completions`）；本端点不替代它们。

## 端点

| 端点 | 认证方式 | 用途 |
| --- | --- | --- |
| `GET /api/internal/mcp/auth-context` | 项目 API Key（Bearer） | 验证项目 API Key 并返回其存储的 Key ID |

## 请求

使用与模型网关一致的方式传递项目 API Key。`Authorization: Bearer` 是标准形式；为兼容网关的 Key 传递规则，也接受 `x-api-key` 与 `x-goog-api-key`。

```bash
curl -sS -D - -o /dev/null https://tokenhub.example.com/api/internal/mcp/auth-context \
  -H "Authorization: Bearer $TOKENHUB_API_KEY"
```

非项目 API Key 的凭据一律拒绝，包括：

- 控制台登录 Token（管理员会话）：在 `/api/admin` 面有效，本端点永不接受。
- 分析凭据（`tha_…`）：在 `/api/v1/analytics/token-costs` 有效，本端点永不接受。
- Provider 凭据或上游 Key：TokenHub 在任何入站面都不接受。

调用方随请求携带的员工、租户、用户或身份头一律忽略。`X-Yootun-Key-Id` 响应值始终由服务端从验证通过的 Key 派生。

## 成功响应

| 字段 | 值 |
| --- | --- |
| 状态码 | `200 OK` |
| `X-Yootun-Key-Id` | 验证通过的 Key 的存储 ID（例如 `key_demo`）：非空、最多 128 字符、不含控制字符，且绝不是 Key 密钥本身 |
| `Cache-Control` | `no-store` |
| 响应体 | `{"status":"ok"}` |

Key ID 是标识符而不是密钥，可以记录并用于用量归因，与管理控制台和 token 成本分析行（`api_key_id`）中的 ID 一致。

## 错误响应

| 状态码 | 代码 | 含义 |
| --- | --- | --- |
| `401` | `invalid_api_key` | 无凭据、`Authorization` 头格式错误、Key 不存在，或凭据不是项目 API Key |
| `403` | `api_key_disabled` | Key 被停用或已吊销（超出轮换宽限期）、客户端 IP 不在 Key 的白名单内，或所属项目不是 active |
| `403` | `api_key_expired` | Key 已过到期时间 |
| `405` | `method_not_allowed` | `GET` 以外的任何方法 |
| `5xx` | `internal_error` | 核验服务自身失败（例如持久层不可用）；调用方必须视为"未知"，绝不能视为"无效" |

错误响应体使用与网关一致的错误结构（`{"error":{"code","message","type"},"request_id"}`）。所有响应——成功、错误与方法回退——都携带 `Cache-Control: no-store`，端点从不重定向，也从不返回可缓存的伪成功。

## 有效性规则

本端点复用网关的项目 Key 认证路径，因此两个面共享同一套规则：

- 提交的密钥必须与某条已存储项目 API Key 哈希匹配。
- `disabled` 或 `revoked` 状态的 Key 被拒绝；唯一例外是仍处于轮换宽限期内的已吊销 Key，它在宽限期结束前继续有效。
- Key 配置了 IP 白名单时，客户端 IP 必须命中。
- 已过期的 Key 即使其他状态正常也拒绝。
- Key 所属项目必须存在且为 active。

由于规则共享，同一时刻 Key 在本端点的判定结果与它在 `GET /v1/models` 及推理端点上的判定结果始终一致。

## 计量与审计行为

验证成功会像任何网关请求一样更新 Key 的 `last_used_at` 显示时间戳。它不产生用量记录、不进入请求日志、不消耗配额。端点绝不记录或回显提交的密钥。

## 部署要求

- 端点由既有后端 HTTP 监听提供（默认端口 `8080`）；不需要新增端口、环境变量、卷或迁移。
- 这是内部面。只对承载 Yootun MCP 部署的网络开放——通过反向代理白名单、内部入口，或不公开发布该路径。公共网关 OpenAPI 契约有意不包含它。
- Docker Compose、原生安装与 Kubernetes 部署无需任何改动即提供该端点，因为它属于后端二进制的一部分。
