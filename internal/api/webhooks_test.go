package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"vue-project-backend/internal/secretbox"
	"vue-project-backend/internal/store"
)

func TestValidateWebhookURL(t *testing.T) {
	ok := []string{
		"https://hooks.slack.com/services/T000/B000/XXXX",
		"https://discord.com/api/webhooks/1/abc",
		"https://example.com:8443/hook?x=1",
		"https://8.8.8.8/hook",
	}
	for _, raw := range ok {
		if _, err := validateWebhookURL(raw); err != nil {
			t.Errorf("%s: unexpected error %v", raw, err)
		}
	}
	bad := []string{
		"", "http://example.com/hook", "ftp://example.com", "example.com/hook",
		"https://localhost/hook", "https://api.localhost/x", "https://127.0.0.1/x",
		"https://10.1.2.3/x", "https://169.254.169.254/latest", "https://[::1]/x",
		"https://100.64.0.1/x", "https://user:pw@example.com/x",
	}
	for _, raw := range bad {
		if _, err := validateWebhookURL(raw); err == nil {
			t.Errorf("%s: want error", raw)
		}
	}
}

func TestWebhookIPBlocked(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "172.16.5.5", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1", "fc00::1", "100.64.1.1", "::ffff:127.0.0.1", "224.0.0.1"} {
		if !webhookIPBlocked(net.ParseIP(ip)) {
			t.Errorf("%s should be blocked", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111", "149.154.167.220"} {
		if webhookIPBlocked(net.ParseIP(ip)) {
			t.Errorf("%s should be allowed", ip)
		}
	}
}

func TestApplyWebhookPayload(t *testing.T) {
	str := func(s string) *string { return &s }
	h := store.Webhook{Enabled: true, Events: []string{"attack"}}
	err := applyWebhookPayload(&h, webhookPayload{Name: str("ops"), Kind: str("telegram"), BotToken: str("123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef123"), ChatID: str("-1001234567890")}, true)
	if err != nil {
		t.Fatalf("telegram: %v", err)
	}
	if h.Endpoint == "" || h.ChatID != "-1001234567890" {
		t.Fatalf("telegram fields not applied: %+v", h)
	}
	h2 := store.Webhook{Events: []string{"attack"}}
	if err := applyWebhookPayload(&h2, webhookPayload{Name: str("x"), Kind: str("telegram"), BotToken: str("nope"), ChatID: str("1")}, true); err == nil {
		t.Fatal("bad bot token accepted")
	}
	h3 := store.Webhook{}
	if err := applyWebhookPayload(&h3, webhookPayload{Name: str("x"), Kind: str("slack"), URL: str("https://hooks.slack.com/a"), Events: []string{"bogus"}}, true); err == nil {
		t.Fatal("no valid events accepted")
	}
	h4 := store.Webhook{Kind: "slack", Name: "x", Endpoint: "https://hooks.slack.com/a", Events: []string{"order"}}
	if err := applyWebhookPayload(&h4, webhookPayload{Kind: str("discord")}, false); err == nil {
		t.Fatal("kind change accepted")
	}
	if err := applyWebhookPayload(&h4, webhookPayload{Events: []string{"order", "attack", "attack"}}, false); err != nil || strings.Join(h4.Events, ",") != "attack,order" {
		t.Fatalf("events = %v, err %v", h4.Events, err)
	}
	if h4.Endpoint != "https://hooks.slack.com/a" {
		t.Fatal("update without URL must keep the stored URL")
	}
}

func TestWebhookRequestBodyAndHint(t *testing.T) {
	ev := webhookEvent{Category: "attack", Type: "attack.started", Severity: "critical", Title: "L7 attack on edge-1", Body: "Flood.", Edge: "edge-1", At: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	target, body, err := webhookRequestBody(store.Webhook{Kind: "telegram", Endpoint: "123:tok", ChatID: "42"}, ev, 7)
	if err != nil || target != "https://api.telegram.org/bot123:tok/sendMessage" {
		t.Fatalf("telegram target %q err %v", target, err)
	}
	var tg map[string]any
	_ = json.Unmarshal(body, &tg)
	if tg["chat_id"] != "42" || !strings.Contains(tg["text"].(string), "L7 attack on edge-1") {
		t.Fatalf("telegram body %s", body)
	}
	_, body, _ = webhookRequestBody(store.Webhook{Kind: "generic", Endpoint: "https://x"}, ev, 7)
	var g map[string]any
	_ = json.Unmarshal(body, &g)
	if g["type"] != "attack.started" || g["edge"] != "edge-1" || g["occurredAt"] != "2026-12-09T10:00:00Z" {
		t.Fatalf("generic body %s", body)
	}
	if got := webhookEndpointHint(store.Webhook{Kind: "slack", Endpoint: "https://hooks.slack.com/services/T0/B0/secretXYZ9"}); got != "hooks.slack.com/…XYZ9" {
		t.Fatalf("hint %q", got)
	}
	if got := webhookEndpointHint(store.Webhook{Kind: "telegram", Endpoint: "123456:secret"}); got != "bot 123456" {
		t.Fatalf("hint %q", got)
	}
}

// TestWebhookClientRefusesPrivateAddresses: the real client refuses to dial
// loopback even when the URL got past validation (e.g. DNS rebinding).
func TestWebhookClientRefusesPrivateAddresses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	d := newWebhookDispatcher(nil, nil, newWebhookHTTPClient(false))
	code, err := d.send(context.Background(), store.Webhook{Kind: "slack", Endpoint: srv.URL}, webhookEvent{Title: "x", At: time.Now()}, 1)
	if err == nil || code != 0 || !strings.Contains(err.Error(), "private or reserved") {
		t.Fatalf("code %d err %v", code, err)
	}
}

type webhookReceiver struct {
	mu       sync.Mutex
	bodies   [][]byte
	headers  []http.Header
	failures int // answer 500 this many times first
}

func (rcv *webhookReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	if rcv.failures > 0 {
		rcv.failures--
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	rcv.bodies = append(rcv.bodies, body)
	rcv.headers = append(rcv.headers, r.Header.Clone())
}

func (rcv *webhookReceiver) count() int {
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	return len(rcv.bodies)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestWebhookDispatch runs the store and dispatcher against MySQL and a local
// TLS receiver: signed delivery, one delivery per event key, retry after a
// 5xx, subscription filtering, edge recipients and the notification hook.
// Needs DORIAN_TEST_MYSQL_DSN with schema.sql loaded; run with -p 1.
func TestWebhookDispatch(t *testing.T) {
	dsn := os.Getenv("DORIAN_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set DORIAN_TEST_MYSQL_DSN to a throwaway database with schema.sql loaded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	box, err := secretbox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	hooks := store.NewWebhookStore(db, box)
	if err := hooks.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := db.ExecContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	owner := exec(`INSERT INTO users (name, email, role, status) VALUES ('o', 'owner@webhook-test.example', 'User', 'Active')`)
	other := exec(`INSERT INTO users (name, email, role, status) VALUES ('x', 'other@webhook-test.example', 'User', 'Active')`)
	serverID := exec(`INSERT INTO servers (name, ip, license_type) VALUES ('wh-edge', '203.0.113.77', 'unified')`)
	exec(`INSERT INTO server_users (server_id, user_id) VALUES (?, ?)`, serverID, owner)
	defer func() {
		db.ExecContext(context.Background(), `DELETE FROM server_users WHERE server_id = ?`, serverID)
		db.ExecContext(context.Background(), `DELETE FROM servers WHERE id = ?`, serverID)
		for _, u := range []int64{owner, other} {
			db.ExecContext(context.Background(), `DELETE FROM users WHERE id = ?`, u)
		}
	}()

	rcv := &webhookReceiver{}
	srv := httptest.NewTLSServer(rcv)
	defer srv.Close()
	client := srv.Client()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	d := newWebhookDispatcher(hooks, db, client)
	d.backoff = []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond}
	d.start(ctx)
	prev := panelWebhooks
	panelWebhooks = d
	defer func() { panelWebhooks = prev }()

	attackHook, err := hooks.Create(ctx, store.Webhook{UserID: owner, Name: "ops", Kind: "generic", Endpoint: srv.URL + "/hook", Secret: "whsec_test", Events: []string{"attack", "license"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// Stored sealed, read back plain.
	var rawEndpoint string
	_ = db.QueryRowContext(ctx, `SELECT endpoint FROM webhooks WHERE id = ?`, attackHook.ID).Scan(&rawEndpoint)
	if rawEndpoint == attackHook.Endpoint || !secretbox.IsSealed(rawEndpoint) {
		t.Fatalf("endpoint not sealed at rest: %q", rawEndpoint)
	}
	if _, err := hooks.Create(ctx, store.Webhook{UserID: other, Name: "orders only", Kind: "generic", Endpoint: srv.URL + "/other", Secret: "s2", Events: []string{"order"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// Edge attack: the owner (assigned to the edge) gets it once even when
	// the edge repeats the start report; "other" is not assigned.
	server := store.Server{ID: serverID, Name: "wh-edge"}
	at := time.Now().UTC()
	emitEdgeAttack(server, "L7", "start", "req-1", at, map[string]any{"detail": "peak 900 req/s."})
	waitFor(t, "attack delivery", func() bool { return rcv.count() >= 1 })
	emitEdgeAttack(server, "L7", "start", "req-1", at, nil)
	time.Sleep(150 * time.Millisecond)
	if n := rcv.count(); n != 1 {
		t.Fatalf("deliveries = %d, want 1", n)
	}
	rcv.mu.Lock()
	body, hdr := rcv.bodies[0], rcv.headers[0]
	rcv.mu.Unlock()
	if hdr.Get("X-Dorian-Event") != "attack.started" {
		t.Fatalf("event header %q", hdr.Get("X-Dorian-Event"))
	}
	if want := "sha256=" + webhookSignature("whsec_test", hdr.Get("X-Dorian-Timestamp"), body); hdr.Get("X-Dorian-Signature") != want {
		t.Fatal("bad signature")
	}
	if !strings.Contains(string(body), "peak 900 req/s.") || !strings.Contains(string(body), `"edge":"wh-edge"`) {
		t.Fatalf("body %s", body)
	}

	// A 5xx is retried; the delivery ends ok after two attempts.
	rcv.mu.Lock()
	rcv.failures = 1
	rcv.mu.Unlock()
	emitEdgeAttack(server, "L7", "stop", "req-1", at, nil)
	waitFor(t, "retried delivery", func() bool { return rcv.count() >= 2 })
	waitFor(t, "delivery record", func() bool {
		items, _ := hooks.ListDeliveries(ctx, attackHook.ID, 10)
		return len(items) == 2 && items[0].Status == store.WebhookDeliveryOK && items[0].Attempts == 2
	})

	// Notifications raised by the back end go out; kinds nobody subscribed to do not.
	notifications := withWebhookNotifications(store.NewNotificationStore(db))
	if _, err := notifications.Upsert(ctx, owner, store.NotificationInput{EventKey: "license-wh-1", Kind: "license", Severity: "critical", Title: "License expired: wh-edge", Status: "expired"}); err != nil {
		t.Fatal(err)
	}
	if _, err := notifications.Upsert(ctx, owner, store.NotificationInput{EventKey: "order-wh-1", Kind: "order", Title: "Order paid", Status: "paid"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "license delivery", func() bool { return rcv.count() >= 3 })
	time.Sleep(150 * time.Millisecond)
	if n := rcv.count(); n != 3 {
		t.Fatalf("deliveries = %d, want 3 (order kind is not subscribed)", n)
	}
	rcv.mu.Lock()
	last := string(rcv.bodies[2])
	rcv.mu.Unlock()
	if !strings.Contains(last, `"type":"license.expired"`) {
		t.Fatalf("license body %s", last)
	}
	db.ExecContext(context.Background(), `DELETE FROM panel_notifications WHERE user_id = ?`, owner)

	// Disabled webhooks get nothing.
	attackHook.Enabled = false
	if _, err := hooks.Update(ctx, attackHook); err != nil {
		t.Fatal(err)
	}
	emitEdgeAttack(server, "L4", "start", "req-2", at, nil)
	time.Sleep(200 * time.Millisecond)
	if n := rcv.count(); n != 3 {
		t.Fatalf("disabled webhook received; deliveries = %d", n)
	}

	got, err := hooks.Get(ctx, owner, attackHook.ID)
	if err != nil || got.LastStatus != store.WebhookDeliveryOK || got.LastDeliveryAt == nil {
		t.Fatalf("last status not recorded: %+v %v", got, err)
	}
	if _, err := hooks.Get(ctx, other, attackHook.ID); !store.IsNotFound(err) {
		t.Fatalf("other user can read the webhook: %v", err)
	}
}
