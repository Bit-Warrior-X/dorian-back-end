# Edge Attack Reporting — Requirements for Angelos / Sparta

Requirements for the **edge side** (Angelos `api_parser`, Sparta) so that every L4/L7 attack reaches the Dorian panel with correct timestamps, even when the panel is briefly unavailable.

Related panel code:

- Report ingest — `internal/api/handlers.go` (`/api/report_xdp`, `parseReportEventTime`, `buildSecurityEvent`)
- L7 incident ingest — `internal/api/report_l7_attack.go`
- Missed-attack backfill from edge archives — `internal/api/attack_archive_backfill.go`
- Attack Console "Full log" — `internal/api/attack_console_archive.go`

Contract for panel → edge calls: [`ANGELOS_API.md`](ANGELOS_API.md)

---

## 1. Background: incident of 2026-11-30

Two L4 RST floods on `edge-20` were never shown on the panel dashboard:

| req_id | Started (UTC) | Duration | Class |
|--------|---------------|----------|-------|
| `1883284568014849` | 2026-11-30 12:02:03 | 11 s | RST |
| `1883310831697922` | 2026-11-30 18:59:30 | 10 s | RST |

Sparta detected and archived both correctly (`sparta/logs/attacks/*-req_<id>.log`, `ALERT hold passed … — panel START`). Angelos then failed to deliver them:

```
[API_PARSER] report_xdp failed command=report_protection data=EVENT_TCP_RST_ATTACK_PROTECION_MODE_START
             req_id=1883284568014849 status=502 retriable=True error=502 Server Error: Bad Gateway
...
[API_PARSER] report_xdp gave up command=report_protection ... req_id=1883284568014849 attempt=5
[API_PARSER] Processing command: {'command': 'report_attack', 'data': 'attack_start', ... 'time': '2026-11-30 13:02:03'}
```

Root causes on the edge:

1. **Events are dropped after 5 attempts (~7 s).** A short panel outage (restart, deploy, proxy 502) loses the attack permanently.
2. **Retries block the queue.** `attack_start` (13:02:03) was only processed at 13:02:10, after the protection event gave up.
3. **Timestamps have no time zone** (`"2026-11-30 13:02:03"`), so a delayed delivery cannot be placed correctly in time (see §5).

The panel now rebuilds missed L4 attacks from the edge archives every 3 minutes, but that is a safety net only: it cannot recover L7 incidents and depends on archive retention.

---

## 2. Scope

Applies to every edge → panel report call:

| Endpoint | Commands |
|----------|----------|
| `POST /api/report_xdp` | `report_attack`, `report_protection`, `report_block_ip`, `report_license` |
| `POST /api/report_l7_attack` | `attack_start`, `attack_update`, `attack_stop` |

Metrics (`/api/report_edge_metrics`) already retry on the next tick and are out of scope, except for §9 logging.

---

## 3. R1 — Durable outbound spool (MUST)

- Write every report to an **on-disk spool before sending**, e.g. `/usr/local/share/dorian/angelos/spool/` (SQLite or append-only JSONL).
- The spool must survive an Angelos restart and a host reboot.
- Remove an entry **only after a 2xx response** from the panel.
- Retry with exponential backoff: 1 s, 2 s, 4 s, … capped at **60 s** between attempts.
- **No attempt limit.** Expire entries only after **7 days**.
- Size cap: e.g. 50 000 events or 50 MB. When full, evict the **oldest `report_block_ip`** events first. Never evict `attack_start`, `attack_stop`, `report_protection`, or `report_l7_attack`.

---

## 4. R2 — Retry classification (MUST)

| Panel response | Action |
|----------------|--------|
| Connection error, timeout, `408`, `429`, `5xx` (incl. `502`/`503`/`504`) | Keep in spool, retry with backoff |
| `2xx` (normally `204`) | Delivered — remove from spool |
| `401` / `403` (`missing token`, `invalid token`) | Keep, retry slowly (every 5 min), log at ERROR |
| Other `4xx` (`400`, `404`, `422`) | Drop, log payload + response body at ERROR |

---

## 5. R3 — Time-zone-aware timestamps (MUST)

Today the edge sends naive local wall-clock time:

```json
"time": "2026-11-30 13:02:03"
```

The panel guesses the edge's UTC offset by comparing that value with its own clock, rounded to 15 minutes (`alignEdgeLocalTime`). This only works when the report arrives within ~7 minutes. With R1 retries, delayed events would be stored at the wrong time.

Send the **time the event happened on the edge** (not the send time) in one of these forms — the panel already accepts both:

```json
"time": "2026-11-30T13:02:03+01:00"
```

```json
"time": "1796040123"
```

Unix milliseconds (`"1796040123000"`) are also accepted.

---

## 6. R4 — Idempotency key `event_id` (MUST)

Retries mean the panel can receive the same event more than once (the panel stored it but the response was lost, or the panel backfill already rebuilt the attack from the archive). Every event must carry a **stable `event_id`** that is identical on every retry.

Recommended format:

```
<req_id>:<command>:<data>[:<class or ip>[:<block time>]]
```

| Event | `event_id` |
|-------|------------|
| Attack start | `1883284568014849:report_attack:attack_start` |
| Attack stop | `1883284568014849:report_attack:attack_stop` |
| Protection start | `1883284568014849:report_protection:EVENT_TCP_RST_ATTACK_PROTECION_MODE_START` |
| IP block (may repeat) | `1883284568014849:report_block_ip:1.2.3.4:1796040125` |
| L7 update | `1883277169262594:report_l7_attack:attack_update:<updated_at>` |

A random UUID generated **once when the event is spooled** is also acceptable.

Example payload:

```json
{
  "token": "<server token>",
  "command": "report_attack",
  "data": "attack_start",
  "req_id": "1883284568014849",
  "time": "2026-11-30T13:02:03+01:00",
  "event_id": "1883284568014849:report_attack:attack_start"
}
```

**Panel counterpart (deployed):** `security_events.event_id` with a unique key on `(server_id, event_id)`. A duplicate is answered `204` and not stored again; for `report_block_ip` the `l4_live_attack` row is skipped too. When an edge sends no `event_id`, the panel derives it with the same formula (`store.SecurityEventID`), so old edges, the backfill and spooled retries all collide on one key. A healthy `report_license` (`data: active`) is acknowledged with `204` and not stored.

---

## 7. R5 — Non-blocking, ordered delivery (MUST)

- Detection code only enqueues and returns; a **background worker** sends.
- Preserve order **per `req_id`**: protection START and `attack_start` must be delivered before protection END and `attack_stop`. Different `req_id`s may be delivered independently.
- Batching is allowed: `/api/report_xdp` accepts a JSON array (`[{…},{…}]`) or several JSON objects concatenated in one body. The token may be sent on the first object only.

---

## 8. R6 — Log retention (SHOULD)

The panel's Attack Console **Full log** and the missed-attack backfill read these files over SSH. On `edge-20` (2026-12-01) only the 2026-11-30 archives remained, Sparta hourly logs went back to 2026-11-26 and Athens access logs to 2026-11-23.

| Path | Minimum retention |
|------|-------------------|
| `/usr/local/share/dorian/sparta/logs/attacks/*-req_<id>.log` | **30 days**, with a size cap (e.g. 1 GB, delete oldest first) |
| `/usr/local/share/dorian/sparta/logs/sparta-YYYYMMDD-HH.log` | **14 days** |
| `/usr/local/share/dorian/athens/nginx/logs/access/access-YYYY-MM-DDTHH.ndjson` | **14 days** |

Never delete an attack archive while events for its `req_id` are still in the spool.

Keep the existing archive header format — the panel backfill parses it:

```
# req_id   : 1883284568014849
# started  : 2026-11-30 13:02:03
# classes  : RST
...
# ended    : 2026-11-30 13:02:14
# duration : 11 s
```

---

## 9. R7 — Attack list endpoint for reconciliation (SHOULD)

The panel can only rebuild **L4** attacks today (from archive headers over SSH). L7 incidents have no archive, so a lost `report_l7_attack` cannot be recovered.

Add a signed endpoint on Angelos, using the same HMAC headers as `/API/license/sites` (`X-Dorian-Timestamp`, `X-Dorian-Signature: v1=hmac(METHOD\npath\nts\nsha256(body))`):

```
GET /API/attacks?since=<unix seconds>&limit=200
```

Response:

```json
{
  "items": [
    {
      "req_id": "1883284568014849",
      "layer": "L4",
      "status": "ended",
      "started_at": 1796040123,
      "ended_at": 1796040134,
      "classes": ["RST"]
    },
    {
      "req_id": "1883277169262594",
      "layer": "L7",
      "status": "ended",
      "started_at": 1796033067,
      "ended_at": 1796033140,
      "vectors": ["flood"]
    }
  ]
}
```

- Times are Unix seconds (UTC).
- Include ongoing attacks with `"status": "active"` and no `ended_at`.
- For L7, the existing full-incident endpoint `GET /API/L7/l7_attack?id=<req_id>&token=<token>` should keep answering for ended incidents for the same retention period.

Signature details (confirmed against the panel's `edgeSignature` in `internal/api/edge_l7.go`):

- Key: the edge's agent token (`servers.token` on the panel, `/usr/local/share/dorian/license/token` on the edge).
- `X-Dorian-Signature: v1=<lowercase hex HMAC-SHA256>` over `METHOD + "\n" + path + "\n" + timestamp + "\n" + sha256_hex(body)`.
- `path` is the URL path without the query string; for `GET` the body hash is `sha256("")`.
- `X-Dorian-Timestamp` is Unix seconds; reject when it is more than 5 minutes off.
- Bearer token (or `?token=`) remains accepted as a fallback.

**Panel status:** the backfill (every 3 minutes) calls this endpoint with `since` = now − 7 days. It imports L4 attacks whose `attack_stop` is missing and pulls L7 incidents the panel lacks (or still shows active) from `GET /API/L7/l7_attack`. Edges that answer `404` fall back to SSH archive parsing.

---

## 10. R8 — Observability (SHOULD)

- Log at ERROR when an event is finally dropped (expired or non-retriable 4xx), including the full payload.
- While the spool is not empty, log once per minute:

  ```
  [API_PARSER] spool depth=12 oldest=45s
  ```

---

## 11. Related bug: Shield decisions rejected (MUST)

Seen in the same logs:

```
[SHIELD] POST https://panel.dorian.center/api/report_shield_decision failed: 400 Client Error: Bad Request
         body={"error":"Bad Request","message":"site id, ip, and decision are required"}
[SHIELD] dropping kind=decision after HTTP 400 (not requeued)
```

Angelos sends some Shield decisions without `site_id`, `ip`, or `decision`. Populate those fields or skip such decisions before sending. Dropping on `400` is correct; the incomplete payload is the bug.

---

## 12. Priority and rollout

| Priority | Items | Why |
|----------|-------|-----|
| P0 — ship together | R1, R2, R3, R4, R5 | Stops losing attacks. R3 and R4 are required for R1 to be safe (no wrong times, no duplicates). |
| P1 | R6, R7 | Full log and recovery for older and L7 attacks. |
| P1 | §11 Shield decisions | Shield decisions are currently lost. |
| P2 | R8 | Operations visibility. |

The panel-side dedupe for `event_id` (§6) should be deployed **before or together with** the edge spool.

---

## 13. Acceptance tests

1. **Panel outage:** stop the panel API (`fuser -k 8080/tcp`), trigger an L4 flood on the edge, wait 10 minutes, start the panel. The attack appears on the dashboard with the edge's real start/end time, exactly once.
2. **Angelos restart during outage:** as test 1, but restart `angelos.service` while the panel is down. The attack is still delivered after the panel returns.
3. **Ordering:** in tests 1–2, the panel stores `attack_start` before `attack_stop`, and the period status is `ended` (not `ongoing`).
4. **Duplicate delivery:** replay the same spooled event twice. The panel shows one attack with one start and one stop event.
5. **Time zone:** on an edge set to `Europe/Amsterdam`, deliver an event 30 minutes late. The panel's `startedAt` equals the edge time converted to UTC.
6. **L7:** stop the panel, run an L7 flood, start the panel. The incident appears with `started_at`/`ended_at` from the edge.
7. **Non-retriable error:** send a malformed report. It is dropped after one attempt and logged with the payload; later events are not blocked.
