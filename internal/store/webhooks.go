package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"vue-project-backend/internal/secretbox"
)

// Webhook kinds: how a delivery is formatted and where it goes.
const (
	WebhookKindGeneric  = "generic"  // signed JSON to any HTTPS URL
	WebhookKindSlack    = "slack"    // Slack-compatible incoming webhook ({"text": ...})
	WebhookKindDiscord  = "discord"  // Discord webhook ({"content": ...})
	WebhookKindTelegram = "telegram" // Telegram Bot API sendMessage
)

// Webhook event categories a webhook can subscribe to.
const (
	WebhookEventAttack  = "attack"
	WebhookEventLicense = "license"
	WebhookEventOrder   = "order"
	WebhookEventEdge    = "edge"
)

// WebhookEventCategories lists every category, in display order.
var WebhookEventCategories = []string{WebhookEventAttack, WebhookEventEdge, WebhookEventLicense, WebhookEventOrder}

// MaxWebhooksPerUser caps how many webhooks one account can keep.
const MaxWebhooksPerUser = 10

// Webhook is one outbound notification target owned by a user. Endpoint
// (URL or Telegram bot token) and Secret (generic signing key) are
// plaintext here and sealed at rest.
type Webhook struct {
	ID             int64
	UserID         int64
	Name           string
	Kind           string
	Endpoint       string
	ChatID         string
	Secret         string
	Events         []string
	Enabled        bool
	LastStatus     string
	LastCode       int
	LastError      string
	LastDeliveryAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Subscribes reports whether the webhook wants events of this category.
func (w Webhook) Subscribes(category string) bool {
	for _, e := range w.Events {
		if e == category {
			return true
		}
	}
	return false
}

// WebhookDelivery is one attempt record for one event on one webhook.
type WebhookDelivery struct {
	ID         int64      `json:"id"`
	WebhookID  int64      `json:"webhookId"`
	EventKey   string     `json:"eventKey"`
	EventType  string     `json:"eventType"`
	Title      string     `json:"title"`
	Status     string     `json:"status"`
	HTTPCode   int        `json:"httpCode"`
	Error      string     `json:"error"`
	Attempts   int        `json:"attempts"`
	CreatedAt  time.Time  `json:"createdAt"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

// Delivery states.
const (
	WebhookDeliveryPending = "pending"
	WebhookDeliveryOK      = "ok"
	WebhookDeliveryFailed  = "failed"
	WebhookDeliverySkipped = "skipped"
)

type WebhookStore interface {
	EnsureSchema(ctx context.Context) error
	ListByUser(ctx context.Context, userID int64) ([]Webhook, error)
	Get(ctx context.Context, userID, id int64) (Webhook, error)
	CountByUser(ctx context.Context, userID int64) (int, error)
	Create(ctx context.Context, hook Webhook) (Webhook, error)
	Update(ctx context.Context, hook Webhook) (Webhook, error)
	Delete(ctx context.Context, userID, id int64) error
	// Subscribed returns enabled webhooks of these users that take the category.
	Subscribed(ctx context.Context, userIDs []int64, category string) ([]Webhook, error)
	// ClaimDelivery records a pending delivery for (webhook, event key). It
	// returns claimed=false when that event was already claimed, so each
	// event is sent at most once per webhook.
	ClaimDelivery(ctx context.Context, webhookID int64, eventKey, eventType, title string) (id int64, claimed bool, err error)
	FinishDelivery(ctx context.Context, webhookID, deliveryID int64, status string, httpCode int, errText string, attempts int) error
	ListDeliveries(ctx context.Context, webhookID int64, limit int) ([]WebhookDelivery, error)
	PruneDeliveries(ctx context.Context, olderThan time.Time) (int64, error)
}

type webhookStore struct {
	db  *sql.DB
	box *secretbox.Box
}

func NewWebhookStore(db *sql.DB, box *secretbox.Box) WebhookStore {
	return &webhookStore{db: db, box: box}
}

func (s *webhookStore) EnsureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS webhooks (
			id BIGINT(20) NOT NULL AUTO_INCREMENT,
			user_id BIGINT(20) NOT NULL,
			name VARCHAR(120) NOT NULL,
			kind VARCHAR(16) NOT NULL,
			endpoint TEXT NOT NULL,
			chat_id VARCHAR(64) NOT NULL DEFAULT '',
			secret TEXT NOT NULL,
			events VARCHAR(255) NOT NULL DEFAULT '',
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			last_status VARCHAR(16) NOT NULL DEFAULT '',
			last_code INT NOT NULL DEFAULT 0,
			last_error VARCHAR(255) NOT NULL DEFAULT '',
			last_delivery_at DATETIME DEFAULT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY idx_webhooks_user (user_id),
			CONSTRAINT fk_webhooks_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS webhook_deliveries (
			id BIGINT(20) NOT NULL AUTO_INCREMENT,
			webhook_id BIGINT(20) NOT NULL,
			event_key VARCHAR(191) NOT NULL,
			event_type VARCHAR(48) NOT NULL DEFAULT '',
			title VARCHAR(255) NOT NULL DEFAULT '',
			status VARCHAR(16) NOT NULL DEFAULT 'pending',
			http_code INT NOT NULL DEFAULT 0,
			error VARCHAR(255) NOT NULL DEFAULT '',
			attempts INT NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			finished_at DATETIME DEFAULT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY uq_webhook_deliveries_event (webhook_id, event_key),
			KEY idx_webhook_deliveries_recent (webhook_id, created_at),
			CONSTRAINT fk_webhook_deliveries_webhook FOREIGN KEY (webhook_id) REFERENCES webhooks (id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

const webhookColumns = `id, user_id, name, kind, endpoint, chat_id, secret, events, enabled,
	last_status, last_code, last_error, last_delivery_at, created_at, updated_at`

func (s *webhookStore) scan(row interface{ Scan(...any) error }) (Webhook, error) {
	var (
		h        Webhook
		events   string
		enabled  int
		lastAt   sql.NullTime
		endpoint string
		secret   string
	)
	if err := row.Scan(&h.ID, &h.UserID, &h.Name, &h.Kind, &endpoint, &h.ChatID, &secret, &events, &enabled,
		&h.LastStatus, &h.LastCode, &h.LastError, &lastAt, &h.CreatedAt, &h.UpdatedAt); err != nil {
		return Webhook{}, err
	}
	var err error
	if h.Endpoint, err = s.open(endpoint); err != nil {
		return Webhook{}, err
	}
	if h.Secret, err = s.open(secret); err != nil {
		return Webhook{}, err
	}
	h.Events = splitWebhookEvents(events)
	h.Enabled = enabled == 1
	if lastAt.Valid {
		t := lastAt.Time
		h.LastDeliveryAt = &t
	}
	return h, nil
}

func (s *webhookStore) seal(v string) (string, error) {
	if s.box == nil || v == "" {
		return v, nil
	}
	return s.box.Seal(v)
}

func (s *webhookStore) open(v string) (string, error) {
	if s.box == nil || v == "" {
		return v, nil
	}
	return s.box.Open(v)
}

// splitWebhookEvents keeps known categories only, de-duplicated, in canonical order.
func splitWebhookEvents(raw string) []string {
	want := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		want[strings.ToLower(strings.TrimSpace(part))] = true
	}
	out := []string{}
	for _, c := range WebhookEventCategories {
		if want[c] {
			out = append(out, c)
		}
	}
	return out
}

func (s *webhookStore) ListByUser(ctx context.Context, userID int64) ([]Webhook, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+webhookColumns+` FROM webhooks WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Webhook{}
	for rows.Next() {
		h, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *webhookStore) Get(ctx context.Context, userID, id int64) (Webhook, error) {
	h, err := s.scan(s.db.QueryRowContext(ctx, `SELECT `+webhookColumns+` FROM webhooks WHERE id = ? AND user_id = ?`, id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return Webhook{}, errNotFound
	}
	return h, err
}

func (s *webhookStore) CountByUser(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhooks WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}

func (s *webhookStore) Create(ctx context.Context, h Webhook) (Webhook, error) {
	endpoint, err := s.seal(h.Endpoint)
	if err != nil {
		return Webhook{}, err
	}
	secret, err := s.seal(h.Secret)
	if err != nil {
		return Webhook{}, err
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO webhooks (user_id, name, kind, endpoint, chat_id, secret, events, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		h.UserID, h.Name, h.Kind, endpoint, h.ChatID, secret, strings.Join(h.Events, ","), boolInt(h.Enabled))
	if err != nil {
		return Webhook{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Webhook{}, err
	}
	return s.Get(ctx, h.UserID, id)
}

// Update saves name, kind, endpoint, chat id, secret, events and enabled.
func (s *webhookStore) Update(ctx context.Context, h Webhook) (Webhook, error) {
	endpoint, err := s.seal(h.Endpoint)
	if err != nil {
		return Webhook{}, err
	}
	secret, err := s.seal(h.Secret)
	if err != nil {
		return Webhook{}, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE webhooks SET name = ?, kind = ?, endpoint = ?, chat_id = ?, secret = ?, events = ?, enabled = ?
		WHERE id = ? AND user_id = ?`,
		h.Name, h.Kind, endpoint, h.ChatID, secret, strings.Join(h.Events, ","), boolInt(h.Enabled), h.ID, h.UserID)
	if err != nil {
		return Webhook{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// MySQL reports 0 for an unchanged row too; tell that apart from a missing one.
		if _, err := s.Get(ctx, h.UserID, h.ID); err != nil {
			return Webhook{}, err
		}
	}
	return s.Get(ctx, h.UserID, h.ID)
}

func (s *webhookStore) Delete(ctx context.Context, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	return nil
}

func (s *webhookStore) Subscribed(ctx context.Context, userIDs []int64, category string) ([]Webhook, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(userIDs))
	marks := make([]string, 0, len(userIDs))
	seen := map[int64]bool{}
	for _, id := range userIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		args = append(args, id)
		marks = append(marks, "?")
	}
	if len(args) == 0 {
		return nil, nil
	}
	args = append(args, category)
	rows, err := s.db.QueryContext(ctx, `SELECT `+webhookColumns+` FROM webhooks
		WHERE enabled = 1 AND user_id IN (`+strings.Join(marks, ",")+`) AND FIND_IN_SET(?, events) > 0
		ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Webhook
	for rows.Next() {
		h, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *webhookStore) ClaimDelivery(ctx context.Context, webhookID int64, eventKey, eventType, title string) (int64, bool, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT IGNORE INTO webhook_deliveries (webhook_id, event_key, event_type, title, status)
		VALUES (?, ?, ?, ?, 'pending')`,
		webhookID, truncateRunes(eventKey, 191), truncateRunes(eventType, 48), truncateRunes(title, 255))
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return 0, false, err
	}
	id, err := res.LastInsertId()
	return id, err == nil, err
}

func (s *webhookStore) FinishDelivery(ctx context.Context, webhookID, deliveryID int64, status string, httpCode int, errText string, attempts int) error {
	errText = truncateRunes(errText, 255)
	if deliveryID > 0 {
		if _, err := s.db.ExecContext(ctx, `
			UPDATE webhook_deliveries SET status = ?, http_code = ?, error = ?, attempts = ?, finished_at = UTC_TIMESTAMP()
			WHERE id = ?`, status, httpCode, errText, attempts, deliveryID); err != nil {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE webhooks SET last_status = ?, last_code = ?, last_error = ?, last_delivery_at = UTC_TIMESTAMP(),
			updated_at = updated_at
		WHERE id = ?`, status, httpCode, errText, webhookID)
	return err
}

func (s *webhookStore) ListDeliveries(ctx context.Context, webhookID int64, limit int) ([]WebhookDelivery, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, webhook_id, event_key, event_type, title, status, http_code, error, attempts, created_at, finished_at
		FROM webhook_deliveries WHERE webhook_id = ? ORDER BY id DESC LIMIT ?`, webhookID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookDelivery{}
	for rows.Next() {
		var (
			d        WebhookDelivery
			finished sql.NullTime
		)
		if err := rows.Scan(&d.ID, &d.WebhookID, &d.EventKey, &d.EventType, &d.Title, &d.Status, &d.HTTPCode,
			&d.Error, &d.Attempts, &d.CreatedAt, &finished); err != nil {
			return nil, err
		}
		if finished.Valid {
			t := finished.Time
			d.FinishedAt = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *webhookStore) PruneDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE created_at < ?`, olderThan.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
