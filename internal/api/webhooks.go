package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vue-project-backend/internal/store"
)

// Webhooks send panel events (attacks, license and order changes) to a
// customer's own endpoint: signed JSON, Slack, Discord or Telegram.
//
// Events come from server-side sources only: edge attack reports and the
// notifications the back end raises itself. Alarms a browser posts to
// /notifications/upsert never leave the panel. Each event has a key, and a
// unique index on (webhook, key) makes each event go out at most once per
// webhook even when edges repeat a report. Delivery runs in the background
// with up to three attempts; a restart drops attempts still waiting.

// webhookEvent is one thing that happened, before formatting per webhook kind.
type webhookEvent struct {
	Category string // store.WebhookEvent*
	Type     string // e.g. attack.started, license.expired
	Key      string // dedupe key; the same key is sent once per webhook
	Severity string // critical, warning, info
	Title    string
	Body     string
	Edge     string
	Site     string
	At       time.Time
	Data     map[string]any
}

type webhookJob struct {
	hook       store.Webhook
	event      webhookEvent
	deliveryID int64
	attempt    int
}

type webhookDispatcher struct {
	store   store.WebhookStore
	db      *sql.DB
	client  *http.Client
	queue   chan webhookJob
	backoff []time.Duration

	mu      sync.Mutex
	buckets map[int64]*webhookBucket
}

type webhookBucket struct {
	windowStart time.Time
	count       int
}

const (
	webhookMaxAttempts  = 3
	webhookRatePerMin   = 30
	webhookQueueSize    = 512
	webhookWorkers      = 4
	webhookTimeout      = 10 * time.Second
	webhookRetention    = 30 * 24 * time.Hour
	webhookResponseKeep = 300
)

// panelWebhooks is set by ConfigureWebhooks; nil means webhooks are off.
var panelWebhooks *webhookDispatcher

// ConfigureWebhooks starts the delivery workers. Call before NewRouter.
func ConfigureWebhooks(ctx context.Context, hooks store.WebhookStore, db *sql.DB) {
	if hooks == nil {
		panelWebhooks = nil
		return
	}
	d := newWebhookDispatcher(hooks, db, newWebhookHTTPClient(false))
	d.start(ctx)
	panelWebhooks = d
}

func newWebhookDispatcher(hooks store.WebhookStore, db *sql.DB, client *http.Client) *webhookDispatcher {
	return &webhookDispatcher{
		store:   hooks,
		db:      db,
		client:  client,
		queue:   make(chan webhookJob, webhookQueueSize),
		backoff: []time.Duration{0, 20 * time.Second, 2 * time.Minute},
		buckets: map[int64]*webhookBucket{},
	}
}

func (d *webhookDispatcher) start(ctx context.Context) {
	for i := 0; i < webhookWorkers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-d.queue:
					d.deliver(ctx, job)
				}
			}
		}()
	}
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			if n, err := d.store.PruneDeliveries(ctx, time.Now().Add(-webhookRetention)); err != nil {
				log.Printf("[webhooks] prune: %v", err)
			} else if n > 0 {
				log.Printf("[webhooks] pruned %d old deliveries", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// emit queues the event for every subscribed webhook of these users. It
// returns at once; lookups and delivery run in the background.
func (d *webhookDispatcher) emit(userIDs []int64, ev webhookEvent) {
	if d == nil || len(userIDs) == 0 || ev.Key == "" || ev.Category == "" {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		d.dispatch(ctx, userIDs, ev)
	}()
}

func (d *webhookDispatcher) dispatch(ctx context.Context, userIDs []int64, ev webhookEvent) {
	hooks, err := d.store.Subscribed(ctx, userIDs, ev.Category)
	if err != nil {
		log.Printf("[webhooks] subscribed %s: %v", ev.Type, err)
		return
	}
	for _, hook := range hooks {
		id, claimed, err := d.store.ClaimDelivery(ctx, hook.ID, ev.Key, ev.Type, ev.Title)
		if err != nil {
			log.Printf("[webhooks] claim hook=%d %s: %v", hook.ID, ev.Key, err)
			continue
		}
		if !claimed {
			continue
		}
		if !d.allow(hook.ID) {
			_ = d.store.FinishDelivery(ctx, hook.ID, id, store.WebhookDeliverySkipped, 0,
				fmt.Sprintf("rate limit: more than %d events a minute", webhookRatePerMin), 0)
			continue
		}
		d.enqueue(webhookJob{hook: hook, event: ev, deliveryID: id, attempt: 1})
	}
}

func (d *webhookDispatcher) enqueue(job webhookJob) {
	select {
	case d.queue <- job:
	default:
		_ = d.store.FinishDelivery(context.Background(), job.hook.ID, job.deliveryID, store.WebhookDeliveryFailed, 0,
			"delivery queue full", job.attempt-1)
	}
}

// allow is a fixed one-minute window per webhook.
func (d *webhookDispatcher) allow(hookID int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	b := d.buckets[hookID]
	if b == nil || now.Sub(b.windowStart) >= time.Minute {
		d.buckets[hookID] = &webhookBucket{windowStart: now, count: 1}
		return true
	}
	if b.count >= webhookRatePerMin {
		return false
	}
	b.count++
	return true
}

func (d *webhookDispatcher) deliver(ctx context.Context, job webhookJob) {
	code, err := d.send(ctx, job.hook, job.event, job.deliveryID)
	if err == nil {
		_ = d.store.FinishDelivery(ctx, job.hook.ID, job.deliveryID, store.WebhookDeliveryOK, code, "", job.attempt)
		return
	}
	if job.attempt < webhookMaxAttempts && webhookRetryable(code) {
		_ = d.store.FinishDelivery(ctx, job.hook.ID, job.deliveryID, store.WebhookDeliveryPending, code, err.Error(), job.attempt)
		next := job
		next.attempt++
		time.AfterFunc(d.backoff[job.attempt], func() { d.enqueue(next) })
		return
	}
	_ = d.store.FinishDelivery(ctx, job.hook.ID, job.deliveryID, store.WebhookDeliveryFailed, code, err.Error(), job.attempt)
}

// webhookRetryable: network errors, 408, 429 and 5xx are worth another try.
func webhookRetryable(code int) bool {
	return code == 0 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

// send makes one HTTP attempt and returns the status code.
func (d *webhookDispatcher) send(ctx context.Context, hook store.Webhook, ev webhookEvent, deliveryID int64) (int, error) {
	target, body, err := webhookRequestBody(hook, ev, deliveryID)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("invalid endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Dorian-Webhooks/1")
	if hook.Kind == store.WebhookKindGeneric {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Dorian-Event", ev.Type)
		req.Header.Set("X-Dorian-Delivery", strconv.FormatInt(deliveryID, 10))
		req.Header.Set("X-Dorian-Timestamp", ts)
		req.Header.Set("X-Dorian-Signature", "sha256="+webhookSignature(hook.Secret, ts, body))
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return 0, webhookNetError(err)
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, webhookResponseKeep))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(snippet))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return resp.StatusCode, nil
}

// webhookSignature is hex HMAC-SHA256 over "<timestamp>.<body>".
func webhookSignature(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// webhookNetError keeps the useful part of a transport error and never echoes
// the endpoint URL, which can carry a token.
func webhookNetError(err error) error {
	var blocked *webhookBlockedError
	if errors.As(err, &blocked) {
		return blocked
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("timed out after 10s")
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return errors.New("host not found")
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return fmt.Errorf("connection failed: %v", opErr.Err)
	}
	return errors.New(truncateText(err.Error(), 200))
}

func truncateText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

var webhookSeverityMark = map[string]string{
	"critical": "🚨",
	"warning":  "⚠️",
	"resolved": "✅",
	"info":     "ℹ️",
}

func webhookPlainText(ev webhookEvent) (headline, detail string) {
	mark := webhookSeverityMark[ev.Severity]
	if mark == "" {
		mark = webhookSeverityMark["info"]
	}
	headline = mark + " " + ev.Title
	lines := []string{}
	if ev.Body != "" {
		lines = append(lines, ev.Body)
	}
	var where []string
	if ev.Site != "" {
		where = append(where, "Site: "+ev.Site)
	}
	if ev.Edge != "" {
		where = append(where, "Edge: "+ev.Edge)
	}
	if len(where) > 0 {
		lines = append(lines, strings.Join(where, " · "))
	}
	lines = append(lines, ev.At.UTC().Format("2 Jan 2006 15:04 UTC"))
	return headline, strings.Join(lines, "\n")
}

// webhookRequestBody returns the URL to post to and the body for this kind.
func webhookRequestBody(hook store.Webhook, ev webhookEvent, deliveryID int64) (string, []byte, error) {
	headline, detail := webhookPlainText(ev)
	var payload any
	target := hook.Endpoint
	switch hook.Kind {
	case store.WebhookKindSlack:
		payload = map[string]any{"text": "*" + headline + "*\n" + detail}
	case store.WebhookKindDiscord:
		payload = map[string]any{"content": truncateText("**"+headline+"**\n"+detail, 1900), "allowed_mentions": map[string]any{"parse": []string{}}}
	case store.WebhookKindTelegram:
		target = "https://api.telegram.org/bot" + hook.Endpoint + "/sendMessage"
		payload = map[string]any{"chat_id": hook.ChatID, "text": truncateText(headline+"\n"+detail, 4000), "disable_web_page_preview": true}
	default:
		data := ev.Data
		if data == nil {
			data = map[string]any{}
		}
		payload = map[string]any{
			"id":         deliveryID,
			"type":       ev.Type,
			"category":   ev.Category,
			"severity":   ev.Severity,
			"title":      ev.Title,
			"body":       ev.Body,
			"edge":       ev.Edge,
			"site":       ev.Site,
			"occurredAt": ev.At.UTC().Format(time.RFC3339),
			"data":       data,
		}
	}
	body, err := json.Marshal(payload)
	return target, body, err
}

// --- outbound HTTP that cannot reach the panel's own network ---------------

type webhookBlockedError struct{ ip string }

func (e *webhookBlockedError) Error() string {
	return "endpoint resolves to a private or reserved address (" + e.ip + "); use a public HTTPS URL"
}

var webhookBlockedNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "2001:db8::/32"} {
		_, n, _ := net.ParseCIDR(cidr)
		out = append(out, n)
	}
	return out
}()

func webhookIPBlocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, n := range webhookBlockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// newWebhookHTTPClient checks the address actually dialled, after DNS, so a
// name that resolves (or re-resolves) to an internal address is refused.
// Redirects are not followed and proxy settings are ignored.
func newWebhookHTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if webhookIPBlocked(net.ParseIP(host)) {
				return &webhookBlockedError{ip: host}
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: webhookTimeout,
		MaxIdleConns:          20,
		IdleConnTimeout:       60 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   webhookTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// --- recipients and event sources -----------------------------------------

// edgeAlertRecipients are active admins plus the active users assigned to the edge.
func edgeAlertRecipients(ctx context.Context, db *sql.DB, serverID int64) ([]int64, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id FROM users WHERE role = 'Admin' AND status = 'Active'
		UNION
		SELECT su.user_id FROM server_users su
		JOIN users u ON u.id = su.user_id AND u.status = 'Active'
		WHERE su.server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// emitEdgeAttack sends an L4 or L7 attack start/stop from an edge report.
func emitEdgeAttack(server store.Server, layer, phase, reqID string, at time.Time, data map[string]any) {
	d := panelWebhooks
	if d == nil || d.db == nil || (phase != "start" && phase != "stop") {
		return
	}
	name := server.Name
	if name == "" {
		name = fmt.Sprintf("edge %d", server.ID)
	}
	if reqID == "" {
		reqID = strconv.FormatInt(at.Unix(), 10)
	}
	ev := webhookEvent{
		Category: store.WebhookEventAttack,
		Key:      fmt.Sprintf("%s:%d:%s:%s", strings.ToLower(layer), server.ID, reqID, phase),
		Edge:     name,
		At:       at,
		Data:     data,
	}
	if ev.Data == nil {
		ev.Data = map[string]any{}
	}
	ev.Data["layer"] = layer
	ev.Data["reqId"] = reqID
	if phase == "start" {
		ev.Type, ev.Severity = "attack.started", "critical"
		ev.Title = fmt.Sprintf("%s attack on %s", layer, name)
		ev.Body = fmt.Sprintf("Edge %s reports a %s flood. Mitigation is running.", name, layer)
	} else {
		ev.Type, ev.Severity = "attack.ended", "resolved"
		ev.Title = fmt.Sprintf("%s attack ended on %s", layer, name)
		ev.Body = fmt.Sprintf("The %s flood on edge %s has stopped.", layer, name)
	}
	if detail, ok := data["detail"].(string); ok && detail != "" {
		ev.Body += " " + detail
	}
	serverID := server.ID
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		users, err := edgeAlertRecipients(ctx, d.db, serverID)
		if err != nil {
			log.Printf("[webhooks] recipients edge=%d: %v", serverID, err)
			return
		}
		d.emit(users, ev)
	}()
}

// l7AttackWebhookData summarises an L7 incident for the webhook payload.
func l7AttackWebhookData(inc store.L7AttackIncident) map[string]any {
	data := map[string]any{}
	if inc.PeakRPS > 0 {
		data["peakRps"] = inc.PeakRPS
	}
	if inc.BlockedIPs > 0 {
		data["blockedIps"] = inc.BlockedIPs
	}
	if inc.UniqueIPs > 0 {
		data["uniqueIps"] = inc.UniqueIPs
	}
	if inc.Duration > 0 {
		data["durationSec"] = inc.Duration
	}
	if len(inc.VectorList) > 0 {
		data["vectors"] = inc.VectorList
	}
	var hosts []string
	for _, s := range inc.Sites {
		for _, k := range []string{"domain", "host", "site"} {
			if v, ok := s[k].(string); ok && v != "" {
				hosts = append(hosts, v)
				break
			}
		}
		if len(hosts) == 5 {
			break
		}
	}
	if len(hosts) > 0 {
		data["sites"] = hosts
	}
	var parts []string
	if inc.PeakRPS > 0 {
		parts = append(parts, fmt.Sprintf("peak %d req/s", inc.PeakRPS))
	}
	if inc.BlockedIPs > 0 {
		parts = append(parts, fmt.Sprintf("%d IPs blocked", inc.BlockedIPs))
	}
	if len(hosts) > 0 {
		parts = append(parts, "sites: "+strings.Join(hosts, ", "))
	}
	if len(parts) > 0 {
		data["detail"] = strings.Join(parts, " · ") + "."
	}
	return data
}

// webhookNotifications forwards the back end's own notifications to the
// user's webhooks. Each status of an alarm is one event: an attack alarm
// going from active to resolved sends twice; a new peak with the same status
// does not.
type webhookNotifications struct {
	store.NotificationStore
}

func withWebhookNotifications(inner store.NotificationStore) store.NotificationStore {
	if inner == nil {
		return nil
	}
	if _, ok := inner.(webhookNotifications); ok {
		return inner
	}
	return webhookNotifications{NotificationStore: inner}
}

func (n webhookNotifications) Upsert(ctx context.Context, userID int64, input store.NotificationInput) (store.PanelNotification, error) {
	item, err := n.NotificationStore.Upsert(ctx, userID, input)
	if err == nil {
		emitNotificationWebhook(userID, input)
	}
	return item, err
}

func emitNotificationWebhook(userID int64, input store.NotificationInput) {
	d := panelWebhooks
	if d == nil {
		return
	}
	category := strings.ToLower(strings.TrimSpace(input.Kind))
	switch category {
	case store.WebhookEventAttack, store.WebhookEventEdge, store.WebhookEventLicense, store.WebhookEventOrder:
	default:
		return
	}
	status := strings.ToLower(strings.TrimSpace(input.Status))
	severity := strings.ToLower(strings.TrimSpace(input.Severity))
	if status == "resolved" || (category == store.WebhookEventEdge && status == "ended") {
		severity = "resolved"
	}
	if category == store.WebhookEventEdge {
		// edge.offline / edge.online read better than the alarm states.
		if status == "ended" {
			status = "online"
		} else {
			status = "offline"
		}
	}
	evType := category
	if status != "" {
		evType += "." + status
	}
	ev := webhookEvent{
		Category: category,
		Type:     evType,
		Key:      "n:" + strings.TrimSpace(input.EventKey) + ":" + status,
		Severity: severity,
		Title:    input.Title,
		Body:     input.Body,
		Edge:     input.ServerName,
		At:       input.At,
		Data:     map[string]any{"status": input.Status},
	}
	if input.ReqID != "" {
		ev.Data["reqId"] = input.ReqID
	}
	d.emit([]int64{userID}, ev)
}

// --- HTTP API ---------------------------------------------------------------

type webhookView struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	EndpointHint   string     `json:"endpointHint"`
	ChatID         string     `json:"chatId,omitempty"`
	Events         []string   `json:"events"`
	Enabled        bool       `json:"enabled"`
	LastStatus     string     `json:"lastStatus"`
	LastCode       int        `json:"lastCode"`
	LastError      string     `json:"lastError"`
	LastDeliveryAt *time.Time `json:"lastDeliveryAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	SigningSecret  string     `json:"signingSecret,omitempty"`
}

// webhookEndpointHint shows where a webhook posts without the token in it.
func webhookEndpointHint(h store.Webhook) string {
	if h.Kind == store.WebhookKindTelegram {
		id, _, _ := strings.Cut(h.Endpoint, ":")
		return "bot " + id
	}
	u, err := url.Parse(h.Endpoint)
	if err != nil || u.Host == "" {
		return "—"
	}
	path := strings.Trim(u.Path, "/")
	if path == "" {
		return u.Host
	}
	tail := path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		tail = path[i+1:]
	}
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	return u.Host + "/…" + tail
}

func toWebhookView(h store.Webhook) webhookView {
	return webhookView{
		ID: h.ID, Name: h.Name, Kind: h.Kind, EndpointHint: webhookEndpointHint(h), ChatID: h.ChatID,
		Events: h.Events, Enabled: h.Enabled, LastStatus: h.LastStatus, LastCode: h.LastCode,
		LastError: h.LastError, LastDeliveryAt: h.LastDeliveryAt, CreatedAt: h.CreatedAt,
	}
}

type webhookPayload struct {
	Name     *string  `json:"name"`
	Kind     *string  `json:"kind"`
	URL      *string  `json:"url"`
	BotToken *string  `json:"botToken"`
	ChatID   *string  `json:"chatId"`
	Events   []string `json:"events"`
	Enabled  *bool    `json:"enabled"`
}

var (
	telegramTokenPattern  = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}$`)
	telegramChatIDPattern = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
)

// validateWebhookURL wants an absolute HTTPS URL to a host name or public IP.
func validateWebhookURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("URL is required")
	}
	if len(raw) > 2048 {
		return "", errors.New("URL is too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("enter a full URL, such as https://hooks.example.com/…")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("the URL must start with https://")
	}
	if u.User != nil {
		return "", errors.New("put credentials in the path or query, not before the host")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return "", errors.New("the URL must point to a public host")
	}
	if ip := net.ParseIP(host); ip != nil && webhookIPBlocked(ip) {
		return "", errors.New("the URL must point to a public address")
	}
	u.Fragment = ""
	return u.String(), nil
}

// applyWebhookPayload validates p onto h. Endpoint fields are required on
// create and optional on update (empty keeps the stored value).
func applyWebhookPayload(h *store.Webhook, p webhookPayload, creating bool) error {
	if p.Name != nil {
		h.Name = strings.TrimSpace(*p.Name)
	}
	if h.Name == "" {
		return errors.New("name is required")
	}
	if len([]rune(h.Name)) > 120 {
		return errors.New("name is too long (120 characters at most)")
	}
	if p.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*p.Kind))
		if !creating && kind != h.Kind {
			return errors.New("the type of a webhook cannot change; create a new one")
		}
		h.Kind = kind
	}
	switch h.Kind {
	case store.WebhookKindGeneric, store.WebhookKindSlack, store.WebhookKindDiscord:
		if p.URL != nil && strings.TrimSpace(*p.URL) != "" {
			clean, err := validateWebhookURL(*p.URL)
			if err != nil {
				return err
			}
			h.Endpoint = clean
		} else if creating {
			return errors.New("URL is required")
		}
		h.ChatID = ""
	case store.WebhookKindTelegram:
		if p.BotToken != nil && strings.TrimSpace(*p.BotToken) != "" {
			token := strings.TrimSpace(*p.BotToken)
			if !telegramTokenPattern.MatchString(token) {
				return errors.New("bot token looks wrong; it is the 123456:ABC… value BotFather gives you")
			}
			h.Endpoint = token
		} else if creating {
			return errors.New("bot token is required")
		}
		if p.ChatID != nil {
			h.ChatID = strings.TrimSpace(*p.ChatID)
		}
		if !telegramChatIDPattern.MatchString(h.ChatID) {
			return errors.New("chat ID must be a number (such as -1001234567890) or a @channelname")
		}
	default:
		return errors.New("type must be generic, slack, discord or telegram")
	}
	if p.Events != nil {
		h.Events = []string{}
		want := map[string]bool{}
		for _, e := range p.Events {
			want[strings.ToLower(strings.TrimSpace(e))] = true
		}
		for _, c := range store.WebhookEventCategories {
			if want[c] {
				h.Events = append(h.Events, c)
			}
		}
	}
	if len(h.Events) == 0 {
		return errors.New("choose at least one kind of event")
	}
	if p.Enabled != nil {
		h.Enabled = *p.Enabled
	}
	return nil
}

func newWebhookSecret() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(buf), nil
}

type webhookAPI struct {
	store      store.WebhookStore
	dispatcher *webhookDispatcher
}

func registerWebhookRoutes(mux *http.ServeMux, d *webhookDispatcher) {
	if d == nil {
		return
	}
	api := &webhookAPI{store: d.store, dispatcher: d}
	for _, prefix := range []string{"/webhooks", "/api/v1/webhooks"} {
		mux.HandleFunc("GET "+prefix, api.list)
		mux.HandleFunc("POST "+prefix, api.create)
		mux.HandleFunc("PUT "+prefix+"/{id}", api.update)
		mux.HandleFunc("DELETE "+prefix+"/{id}", api.remove)
		mux.HandleFunc("POST "+prefix+"/{id}/test", api.test)
		mux.HandleFunc("POST "+prefix+"/{id}/rotate-secret", api.rotate)
		mux.HandleFunc("GET "+prefix+"/{id}/deliveries", api.deliveries)
	}
}

func (a *webhookAPI) load(w http.ResponseWriter, r *http.Request) (int64, store.Webhook, bool) {
	userID, ok := requireNotificationUser(w, r)
	if !ok {
		return 0, store.Webhook{}, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid webhook id")
		return 0, store.Webhook{}, false
	}
	hook, err := a.store.Get(r.Context(), userID, id)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "webhook not found")
		} else {
			writeError(w, http.StatusInternalServerError, "failed to load webhook")
		}
		return 0, store.Webhook{}, false
	}
	return userID, hook, true
}

func decodeWebhookPayload(w http.ResponseWriter, r *http.Request) (webhookPayload, bool) {
	var p webhookPayload
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	if err := dec.Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return p, false
	}
	return p, true
}

func (a *webhookAPI) list(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireNotificationUser(w, r)
	if !ok {
		return
	}
	hooks, err := a.store.ListByUser(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load webhooks")
		return
	}
	items := make([]webhookView, 0, len(hooks))
	for _, h := range hooks {
		items = append(items, toWebhookView(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"limit":  store.MaxWebhooksPerUser,
		"events": store.WebhookEventCategories,
	})
}

func (a *webhookAPI) create(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireNotificationUser(w, r)
	if !ok {
		return
	}
	p, ok := decodeWebhookPayload(w, r)
	if !ok {
		return
	}
	n, err := a.store.CountByUser(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count webhooks")
		return
	}
	if n >= store.MaxWebhooksPerUser {
		writeError(w, http.StatusConflict, fmt.Sprintf("you can keep up to %d webhooks; delete one first", store.MaxWebhooksPerUser))
		return
	}
	hook := store.Webhook{UserID: userID, Enabled: true, Events: append([]string(nil), store.WebhookEventCategories...)}
	if err := applyWebhookPayload(&hook, p, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if hook.Kind == store.WebhookKindGeneric {
		if hook.Secret, err = newWebhookSecret(); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create signing secret")
			return
		}
	}
	saved, err := a.store.Create(r.Context(), hook)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save webhook")
		return
	}
	view := toWebhookView(saved)
	view.SigningSecret = saved.Secret
	writeJSON(w, http.StatusCreated, view)
}

func (a *webhookAPI) update(w http.ResponseWriter, r *http.Request) {
	_, hook, ok := a.load(w, r)
	if !ok {
		return
	}
	p, ok := decodeWebhookPayload(w, r)
	if !ok {
		return
	}
	if err := applyWebhookPayload(&hook, p, false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := a.store.Update(r.Context(), hook)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save webhook")
		return
	}
	writeJSON(w, http.StatusOK, toWebhookView(saved))
}

func (a *webhookAPI) remove(w http.ResponseWriter, r *http.Request) {
	userID, hook, ok := a.load(w, r)
	if !ok {
		return
	}
	if err := a.store.Delete(r.Context(), userID, hook.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (a *webhookAPI) rotate(w http.ResponseWriter, r *http.Request) {
	_, hook, ok := a.load(w, r)
	if !ok {
		return
	}
	if hook.Kind != store.WebhookKindGeneric {
		writeError(w, http.StatusBadRequest, "only JSON webhooks are signed")
		return
	}
	secret, err := newWebhookSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create signing secret")
		return
	}
	hook.Secret = secret
	saved, err := a.store.Update(r.Context(), hook)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save webhook")
		return
	}
	view := toWebhookView(saved)
	view.SigningSecret = secret
	writeJSON(w, http.StatusOK, view)
}

// test sends one sample event now, whether or not the webhook is enabled,
// and reports the result.
func (a *webhookAPI) test(w http.ResponseWriter, r *http.Request) {
	_, hook, ok := a.load(w, r)
	if !ok {
		return
	}
	ev := webhookEvent{
		Category: "test",
		Type:     "test",
		Key:      fmt.Sprintf("test:%d", time.Now().UnixNano()),
		Severity: "info",
		Title:    "Test from Dorian",
		Body:     fmt.Sprintf("Webhook \"%s\" is connected. Attack, license and order events you chose will arrive here.", hook.Name),
		At:       time.Now().UTC(),
		Data:     map[string]any{"test": true},
	}
	deliveryID, _, err := a.store.ClaimDelivery(r.Context(), hook.ID, ev.Key, ev.Type, ev.Title)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record delivery")
		return
	}
	code, sendErr := a.dispatcher.send(r.Context(), hook, ev, deliveryID)
	status, msg := store.WebhookDeliveryOK, ""
	if sendErr != nil {
		status, msg = store.WebhookDeliveryFailed, sendErr.Error()
	}
	_ = a.store.FinishDelivery(context.WithoutCancel(r.Context()), hook.ID, deliveryID, status, code, msg, 1)
	writeJSON(w, http.StatusOK, map[string]any{"ok": sendErr == nil, "httpCode": code, "error": msg})
}

func (a *webhookAPI) deliveries(w http.ResponseWriter, r *http.Request) {
	_, hook, ok := a.load(w, r)
	if !ok {
		return
	}
	items, err := a.store.ListDeliveries(r.Context(), hook.ID, 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load deliveries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
