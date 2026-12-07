package api

import (
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

func TestBuildLicenseTimelineMergesOrdersAndEvents(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	paid := now.Add(-24 * time.Hour)
	orderID := int64(10)

	events := []store.LicenseEvent{
		{
			ID:        1,
			EventType: store.LicenseEventRenewed,
			Title:     "Service renewed via order #10",
			OrderID:   &orderID,
			EventAt:   now,
		},
	}
	orders := []store.LicenseHistoryOrder{
		{
			ID:        10,
			Kind:      store.OrderKindRenewal,
			Status:    store.OrderStatusActive,
			Total:     240,
			Currency:  "USD",
			Summary:   "2 license renewals",
			CreatedAt: paid,
			PaidAt:    &paid,
			ActivatedAt: &now,
		},
		{
			ID:          9,
			Kind:        store.OrderKindNew,
			Status:      store.OrderStatusActive,
			Total:       250,
			Currency:    "USD",
			Summary:     "Edge L7",
			CreatedAt:   now.Add(-30 * 24 * time.Hour),
			ActivatedAt: ptrTime(now.Add(-29 * 24 * time.Hour)),
		},
	}

	timeline := buildLicenseTimeline(events, orders)
	if len(timeline) != 2 {
		t.Fatalf("expected 2 timeline entries (event covers order 10, order 9 injected), got %d", len(timeline))
	}
	if timeline[0].EventType != store.LicenseEventRenewed {
		t.Fatalf("newest entry should be renewal event, got %s", timeline[0].EventType)
	}
	if timeline[0].Order == nil || timeline[0].Order.ID != 10 {
		t.Fatal("renewal event should embed order #10")
	}
	if timeline[1].Source != "order" || timeline[1].OrderID == nil || *timeline[1].OrderID != 9 {
		t.Fatalf("older order without event should appear as order entry, got %+v", timeline[1])
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
