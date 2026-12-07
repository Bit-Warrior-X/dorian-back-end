# Dorian Back-End ↔ Angelos API

Contract for HTTP calls from the **Dorian control-plane back-end** to the **Angelos** edge agent (`api_parser` / `angelos.service`) on each protected host.

The Vue front-end never talks to Angelos. Dashboard mutations hit Dorian; Dorian pushes JSON to the edge.

Machine-readable OpenAPI 3.0: [`../angelos_api.yml`](../angelos_api.yml)

Source of truth in code:

- L7 push helpers — `internal/api/l7_site_push.go`
- L7 temporary blacklist — `internal/api/handlers.go`
- L4 client — `internal/api/agent_client.go`

---

## Overview

```
┌─────────────────┐     JWT / panel API      ┌──────────────────┐
│  Dorian Front   │ ───────────────────────► │  Dorian Back-End │
└─────────────────┘                          └────────┬─────────┘
                                                      │
                         POST application/json        │
                         http://{edge-ip}:5000/API/…  │
                                                      ▼
                                             ┌─────────────────┐
                                             │ Angelos :5000   │
                                             │ (api_parser)    │
                                             └────────┬────────┘
                                                      │
                                    configures Athens (L7) / Sparta (L4)
```

| Item | Value |
|------|--------|
| Base URL | `http://{edge-server-ip}:5000` |
| Default port | `5000` (`AGENT_PORT` / `agentPort`) |
| Scheme | `http` by default (`AGENT_SCHEME` / `agentScheme`) |
| Method | **POST** for all endpoints in this document |
| Content-Type | `application/json` |
| Success | HTTP **2xx** (body may be empty or JSON) |
| Failure | Non-2xx → Dorian typically returns **502** to the panel |

### Scope

| Scope | Behavior |
|-------|----------|
| **Site-scoped** | Dorian POSTs once **per edge** assigned to the site. Payload includes that edge’s `serverId` / `server_id`. |
| **Server-scoped** | Single POST to one edge IP (listening ports, L4, temporary blacklist). |

### Authentication

Every panel → edge request (`/API/L4/*`, `/API/L7/*`, `/API/license/*`, `GET /API/attacks`,
`GET /API/L7/l7_attack`) carries the v1 signature below. What else is sent depends on what
the edge advertised in `auth_caps` on its latest `report_edge_metrics`
(see `EDGE_TOKEN_TRANSPORT_SPEC.md`):

| Edge advertises | Also sent |
|-------|----------|
| nothing (legacy) | L4: body `token` = edge `servers.token` (falls back to `AGENT_TOKEN`) and `Authorization: Bearer {AGENT_TOKEN}` when configured. Shield and `/API/license/*`: body `token`. `l7_attack`: `?token=` and `Authorization: Bearer`. |
| `"auth_caps": ["hmac-v1"]` | Nothing: no `token` field, query parameter or `Authorization` header. Angelos must authenticate by the signature alone. |

The panel can force legacy mode for every edge with `EDGE_LEGACY_TOKEN_AUTH=true`.

#### L7 request signature (Angelos must enforce)

Every `POST /API/L7/*` from Dorian carries:

| Header | Value |
|--------|-------|
| `X-Dorian-Timestamp` | Unix seconds when the request was built. |
| `X-Dorian-Signature` | `v1=` + hex(HMAC-SHA256(key = edge token, message)) |

`message` is four lines joined with `\n` (no trailing newline):

```
POST
/API/L7/l7_update_site          <- request path, no query string
1791383339                      <- the X-Dorian-Timestamp value
<hex SHA-256 of the raw request body>
```

Angelos should reject with `401` when either header is missing, the timestamp is more
than 5 minutes from its clock, or the constant-time comparison of the signature fails.
Reference implementation and test vectors: `verifyEdgeSignature` in
`internal/api/edge_l7.go` / `edge_l7_test.go`.

L7 pushes use `AGENT_SCHEME` / `AGENT_PORT` (default `http` / `5000`), like L4. The
signature stops forged and replayed pushes but does not hide the payload. Site
pushes include customer TLS private keys, so switch to `AGENT_SCHEME=https` once
Angelos serves TLS on that port.

---

## Endpoint catalog

### L7 — WAF

| Path | Scope | When Dorian calls it |
|------|-------|----------------------|
| `POST /API/L7/l7_update_whitelist` | Site | WAF whitelist create/update/delete |
| `POST /API/L7/l7_update_blacklist` | Site | WAF blacklist mutations |
| `POST /API/L7/l7_update_geolocation` | Site | Geo rules (ENABLE only) |
| `POST /API/L7/l7_update_antiheader` | Site | Anti-header rules |
| `POST /API/L7/l7_update_intervalfreqlimit` | Site | Interval frequency limits |
| `POST /API/L7/l7_update_secondfreqlimit` | Site | Per-second frequency limits |
| `POST /API/L7/l7_update_responsefreq` | Site | Response-code frequency limits |
| `POST /API/L7/l7_update_useragent` | Site | User-agent rules |
| `POST /API/L7/l7_update_temporaryblacklist` | Server | Edge reports / control-plane temp blacklist sync |
| `POST /API/L7/l7_update_l7guard` | Server | L7 Guard abuse-detector settings (Configure edges → L7 Guard) |
| `GET /API/L7/l7guard` | Server | Read effective L7 Guard settings (agent / diagnostics) |
| `GET /API/L7/l7_attacks` | Server | List recorded L7 attack incidents on the edge (request counts: blocked / passed / ratio) |
| `GET /API/L7/l7_attack` | Server | Full L7 attack incident (`?id=`); timeline is blocked vs passed requests (not bandwidth) |

Anti-CC rules are included inside `l7_update_site` (`waf_rules.waf_anticc`); there is no separate incremental Anti-CC push path today.

**L7 Guard push** (`l7_update_l7guard`) — server-scoped; body includes edge `token`, `serverId`, and `l7guard` (or `reset: true`). Fields: `enabled`, `xdp`, `window`, `rst_threshold`, `rej_threshold`, `bad_threshold`, `req_threshold`, `block_ttl`, `block_max_ttl`, `allow_ips`. Omitted fields use defaults. Applied within ~10s (no nginx reload). Effective settings also appear in `report_edge_configure` under `l7.edge.l7guard`.

**Typical WAF rule payload shape** (whitelist example):

```json
{
  "serverId": 1033,
  "siteId": 55,
  "serverIp": "203.0.113.10",
  "rules": [
    {
      "id": 101,
      "wafRuleId": 42,
      "ips": "192.168.1.0/24,10.0.0.5",
      "url": "/*",
      "method": "GET,POST",
      "description": "Office network bypass"
    }
  ]
}
```

Field names for other WAF endpoints follow the same envelope (`serverId`, `siteId`, `serverIp`, `rules`) with rule-specific properties — see OpenAPI schemas.

---

### L7 — Site lifecycle & traffic

| Path | Scope | When Dorian calls it |
|------|-------|----------------------|
| `POST /API/L7/l7_update_site` | Site | Site create/update — **full** site config push |
| `POST /API/L7/l7_update_domain` | Site | Domain rename (`old_domain` → `new_domain`) |
| `POST /API/L7/l7_delete_site` | Site | Site removed from panel (HTTP **404** = outdated Angelos → warning only) |
| `POST /API/L7/l7_update_upstreamservers` | Site | Upstream origin list changed |
| `POST /API/L7/l7_update_origin_routes` | Site | Listen-port → origin routing rules changed |
| `POST /API/L7/l7_update_listeningports` | Server | Edge listening ports changed |
| `POST /API/L7/l7_update_site_listeningports` | Server | Site↔port selection changed |
| `POST /API/L7/l7_update_compress` | Site | Gzip MIME settings changed |
| `POST /API/L7/l7_update_cacherules` | Site | Cache rules changed |
| `POST /API/L7/l7_clear_cache` | Site | Clear all cache for site |
| `POST /API/L7/l7_clear_url_cache` | Site | Clear cache by URL match |

**Full site push** (`l7_update_site`) — snake_case keys:

```json
{
  "server_id": 1033,
  "site_id": 55,
  "domain": "www.example.com",
  "ssl": {
    "ssl_type": "custom",
    "ssl_cert": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----",
    "ssl_cert_key": "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----"
  },
  "waf_rules": {
    "waf_rule_id": 42,
    "waf_whitelist": [],
    "waf_blacklist": [],
    "waf_geolocation": [],
    "waf_anticc": [],
    "waf_antiheader": [],
    "waf_intervalfreqlimit": [],
    "waf_secondfreqlimit": [],
    "waf_responsefreq": [],
    "waf_useragent": []
  },
  "compress_settings": {
    "css": true,
    "html": true,
    "js": true,
    "audio": false,
    "font": true,
    "applications": false
  },
  "cache_rules": [],
  "http_ports": [],
  "https_ports": [],
  "upstream_servers": [
    {
      "id": 12,
      "serverId": 1033,
      "ip_port": "10.10.0.5:8080",
      "protocol": "http",
      "description": "Primary origin"
    }
  ],
  "origin_routes": {
    "server_id": 1033,
    "site_id": 55,
    "http": [
      {
        "ports": [80],
        "upstreams": [
          {
            "id": 12,
            "serverId": 1033,
            "ip_port": "10.10.0.5:8080",
            "protocol": "http",
            "description": "Primary origin"
          }
        ]
      }
    ],
    "https": []
  }
}
```

Flat `http_ports` / `https_ports` / `upstream_servers` remain the **union** of all route ports and origins for older Angelos builds. Prefer `origin_routes` (also pushed via `l7_update_origin_routes`) to route each listen port to its own origin pool.

**Origin routes replace** (`l7_update_origin_routes`):

```json
{
  "server_id": 1033,
  "site_id": 55,
  "http": [
    { "ports": [80], "upstreams": [{ "id": 1, "serverId": 1033, "ip_port": "10.0.0.1:8080", "protocol": "http", "description": "" }] },
    { "ports": [9000, 9001], "upstreams": [{ "id": 3, "serverId": 1033, "ip_port": "10.0.0.3:8080", "protocol": "http", "description": "" }] }
  ],
  "https": [
    { "ports": [443], "upstreams": [{ "id": 8, "serverId": 1033, "ip_port": "10.0.0.8:443", "protocol": "https", "description": "" }] }
  ]
}
```

**Delete site:**

```json
{
  "server_id": 1033,
  "site_id": 55,
  "domain": "www.example.com"
}
```

**Domain update:**

```json
{
  "server_id": 1033,
  "site_id": 55,
  "old_domain": "old.example.com",
  "new_domain": "www.example.com"
}
```

**Clear URL cache:**

```json
{
  "serverId": 1033,
  "siteId": 55,
  "serverIp": "203.0.113.10",
  "match_type": "wildcard",
  "match_content": "www.example.com/*/api/*"
}
```

---

### L4 — Firewall (Sparta via Angelos)

Default paths (overridable via config):

| Path | Config key | Purpose |
|------|------------|---------|
| `POST /API/L4/l4_firewall_data` | `agentL4Path` / `AGENT_L4_PATH` | Push full L4 XDP config |
| `POST /API/L4/options` | `agentL4OptionsPath` / `AGENT_L4_OPTIONS_PATH` | List NICs + attach modes |
| `POST /API/L4/add_white_ip` | — | Add whitelist IP |
| `POST /API/L4/remove_white_ip` | — | Remove whitelist IP |
| `POST /API/L4/remove_white_ip_all` | — | Clear whitelist |
| `POST /API/L4/add_block_ip` | — | Add blacklist IP |
| `POST /API/L4/remove_block_ip` | — | Remove blacklist IP |
| `POST /API/L4/remove_block_ip_all` | — | Clear blacklist |

**Auth body** (options / clear-all):

```json
{ "token": "edge-agent-token-example" }
```

**Add/remove single IP:**

```json
{
  "token": "edge-agent-token-example",
  "ip": "198.51.100.77"
}
```

**L4 config push** — `token` plus L4 fields from `store.L4Config` (device, attach mode, SYN/ACK/UDP/ICMP thresholds, geo, connection limits, …). Full field list: OpenAPI schema `L4ConfigPush`.

**Options response example:**

```json
{
  "interfaces": ["eth0", "eth1"],
  "attachModes": ["native", "skb", "drv"],
  "attachModesByInterface": {
    "eth0": ["native", "skb"],
    "eth1": ["skb"]
  }
}
```

---

## Error handling

| Situation | Angelos | Dorian behavior |
|-----------|---------|-----------------|
| Apply OK | `2xx` | Continue |
| Apply failed | `4xx` / `5xx` | Log body (truncated); panel often gets **502** |
| `l7_delete_site` / `l7_update_domain` on old agent | `404` | Treated as **warning** (site still removed/updated in DB) |
| Timeout | TCP/HTTP timeout | Default agent timeout **5s** (`AGENT_TIMEOUT_SECONDS`) |

L4 client wraps non-2xx as `AgentResponseError` with status + body snippet.

---

## Dorian reverse direction (edge → control plane)

Not Angelos “outbound API”, but related edge callbacks the back-end exposes:

| Panel / API path | Purpose |
|------------------|---------|
| `POST /report_xdp` · `/api/report_xdp` · `/api/v1/report_xdp` | L4 attack / XDP reports |
| `POST /report_l7_attack` · `/api/report_l7_attack` · `/api/v1/report_l7_attack` | L7 attack incident start / update / stop |
| `POST /report_sharing_event` · `/api/report_sharing_event` · `/api/v1/report_sharing_event` | Proxy Shield sharing alert / close |
| `POST /report_mac_scan` · `/api/report_mac_scan` · `/api/v1/report_mac_scan` | Proxy Shield MAG/Stalker MAC flood |
| `POST /report_shield_decision` · `/api/report_shield_decision` · `/api/v1/report_shield_decision` | Proxy Shield deny / dry-run decision log |
| `POST /temporary_blacklist_added` · `/api/temporary_blacklist_added` · `/api/v1/temporary_blacklist_added` | Temporary blacklist notified from edge |
| `POST /report_edge_configure` · `/api/report_edge_configure` · `/api/v1/report_edge_configure` | Periodic full edge configure snapshot (L4 lists/config, listening ports, temp blacklist, L7 Guard, site compress/upstreams/ports) |
| `POST /report_cache_hit` · `/api/report_cache_hit` · `/api/v1/report_cache_hit` | Cache hit / miss counters from Athens |
| `POST /report_edge_metrics` · `/api/report_edge_metrics` · `/api/v1/report_edge_metrics` | Closed Sparta + Athens metrics batch (`metrics_sync`, ~60s). Replaces panel scrape of Athens `:9000` / Sparta history |

Edge ingest uses the edge `token` (public auth paths). Prefer `/api/v1/…` for new agents; bare and `/api/…` remain for older Angelos builds.

`report_edge_metrics` stores idempotent minute buckets by `(server_id, endpoint, timestamp)`. Prefer `items[]`; top-level `source`/`endpoint`/`timestamp`/`payload` mirror a single item. Set `METRICS_SCRAPE_ENABLED=true` only if you need the legacy Athens pull collector.

Angelos posts `report_edge_configure` about every 60s (`EDGE_LIST_SYNC_INTERVAL`). Dorian authenticates with the edge `token` and reconciles MySQL/Redis for that server so panel and edge stay aligned. L7 Guard settings under `l7.edge.l7guard` are upserted into panel storage.

After ingest of a one-shot temp-blacklist event, Dorian may also call Angelos `l7_update_temporaryblacklist` to keep L7 in sync.

---

## Configuration reference

| Env / JSON | Default | Role |
|------------|---------|------|
| `AGENT_SCHEME` / `agentScheme` | `http` | URL scheme to edge |
| `AGENT_PORT` / `agentPort` | `5000` | Angelos listen port |
| `AGENT_TOKEN` / `agentToken` | *(empty)* | Optional bearer + L4 token fallback |
| `AGENT_L4_PATH` / `agentL4Path` | `/API/L4/l4_firewall_data` | L4 config path |
| `AGENT_L4_OPTIONS_PATH` / `agentL4OptionsPath` | `/API/L4/options` | L4 options path |
| `AGENT_TIMEOUT_SECONDS` / `agentTimeoutSeconds` | `5` | HTTP client timeout |

Per-edge credentials: `servers.ip`, `servers.token`.

---

## Quick test from the control plane

```sh
EDGE=203.0.113.10
TOKEN='edge-token-from-servers-table'

# L4 options
curl -sS -X POST "http://${EDGE}:5000/API/L4/options" \
  -H 'Content-Type: application/json' \
  -d "{\"token\":\"${TOKEN}\"}"

# L7 clear cache (example site-scoped body)
curl -sS -X POST "http://${EDGE}:5000/API/L7/l7_clear_cache" \
  -H 'Content-Type: application/json' \
  -d '{"serverId":1033,"siteId":55,"serverIp":"203.0.113.10"}'
```

---

## Maintaining this document

1. Prefer updating [`angelos_api.yml`](../angelos_api.yml) schemas when payloads change.
2. Keep this Markdown catalog in sync when adding/removing paths in `l7_site_push.go` or `agent_client.go`.
3. OpenAPI can be previewed with Swagger UI / Redoc against `angelos_api.yml`.
