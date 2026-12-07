package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

// licenseHistoryEntry is one row in the CDN-style service history timeline.
// Lifecycle events and commercial order milestones share the same feed.
type licenseHistoryEntry struct {
	ID        string                     `json:"id"`
	Source    string                     `json:"source"` // lifecycle | order
	EventType string                     `json:"eventType"`
	Title     string                     `json:"title"`
	Body      string                     `json:"body,omitempty"`
	OrderID   *int64                     `json:"orderId,omitempty"`
	Order     *store.LicenseHistoryOrder `json:"order,omitempty"`
	Amount    *float64                   `json:"amount,omitempty"`
	Currency  string                     `json:"currency,omitempty"`
	At        time.Time                  `json:"at"`
}

type licenseHistoryResponse struct {
	License  store.License                `json:"license"`
	Summary  store.LicenseHistorySummary  `json:"summary"`
	Events   []store.LicenseEvent         `json:"events"`
	Orders   []store.LicenseHistoryOrder  `json:"orders"`
	Timeline []licenseHistoryEntry        `json:"timeline"`
}

func (svc *orderService) handleLicenseHistory(w http.ResponseWriter, r *http.Request) {
	license, _, ok := svc.loadLicenseFor(w, r)
	if !ok {
		return
	}
	events, err := svc.orders.ListLicenseEventsForTarget(r.Context(), license.Scope, license.TargetID)
	if err != nil {
		writeOrderError(w, err)
		return
	}
	if len(events) == 0 {
		_ = svc.backfillLicenseHistory(r.Context(), license)
		events, err = svc.orders.ListLicenseEventsForTarget(r.Context(), license.Scope, license.TargetID)
		if err != nil {
			writeOrderError(w, err)
			return
		}
	}
	orders, err := svc.orders.ListOrdersForTarget(r.Context(), license.UserID, license.Scope, license.TargetID)
	if err != nil {
		writeOrderError(w, err)
		return
	}
	historyOrders := make([]store.LicenseHistoryOrder, 0, len(orders))
	for _, order := range orders {
		historyOrders = append(historyOrders, toHistoryOrder(order))
	}
	writeJSON(w, http.StatusOK, licenseHistoryResponse{
		License:  license,
		Summary:  buildLicenseHistorySummary(license, events, historyOrders),
		Events:   events,
		Orders:   historyOrders,
		Timeline: buildLicenseTimeline(events, historyOrders),
	})
}

func toHistoryOrder(order store.Order) store.LicenseHistoryOrder {
	edgeNames := make([]string, 0)
	siteDomains := make([]string, 0)
	for _, edge := range order.Details.Edges {
		edgeNames = append(edgeNames, firstNonEmpty(edge.Name, edge.IP, fmt.Sprintf("edge #%d", edge.ServerID)))
	}
	for _, site := range order.Details.Sites {
		siteDomains = append(siteDomains, firstNonEmpty(site.Domain, fmt.Sprintf("site #%d", site.SiteID)))
	}
	return store.LicenseHistoryOrder{
		ID:                order.ID,
		Kind:              order.Kind,
		Purpose:           order.Purpose,
		Status:            order.Status,
		Period:            order.Period,
		Currency:          order.Currency,
		Total:             order.Total,
		InvoiceNo:         order.InvoiceNo,
		Summary:           orderNotifySummary(order),
		PlatformServerIDs: append([]int64{}, order.Details.PlatformServerIDs...),
		EdgeNames:         edgeNames,
		SiteDomains:       siteDomains,
		CreatedAt:         order.CreatedAt,
		SubmittedAt:       order.SubmittedAt,
		PaidAt:            order.PaidAt,
		ActivatedAt:       order.ActivatedAt,
		CancelledAt:       order.CancelledAt,
	}
}

// buildLicenseTimeline merges lifecycle events and commercial order milestones
// into one newest-first feed so service history reads like a CDN billing ledger.
func buildLicenseTimeline(events []store.LicenseEvent, orders []store.LicenseHistoryOrder) []licenseHistoryEntry {
	byOrder := make(map[int64]store.LicenseHistoryOrder, len(orders))
	for _, order := range orders {
		byOrder[order.ID] = order
	}
	coveredOrders := map[int64]bool{}
	out := make([]licenseHistoryEntry, 0, len(events)+len(orders))

	for _, event := range events {
		entry := licenseHistoryEntry{
			ID:        fmt.Sprintf("event-%d", event.ID),
			Source:    "lifecycle",
			EventType: event.EventType,
			Title:     event.Title,
			Body:      event.Body,
			OrderID:   event.OrderID,
			At:        event.EventAt,
		}
		if event.OrderID != nil {
			coveredOrders[*event.OrderID] = true
			if order, ok := byOrder[*event.OrderID]; ok {
				o := order
				entry.Order = &o
				if order.Status == store.OrderStatusActive || order.Status == store.OrderStatusCancelled {
					amount := order.Total
					entry.Amount = &amount
					entry.Currency = order.Currency
				}
			}
		}
		out = append(out, entry)
	}

	for _, order := range orders {
		if coveredOrders[order.ID] {
			continue
		}
		entry := orderTimelineEntry(order)
		o := order
		entry.Order = &o
		out = append(out, entry)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].At.Equal(out[j].At) {
			return out[i].ID > out[j].ID
		}
		return out[i].At.After(out[j].At)
	})
	return out
}

func orderTimelineEntry(order store.LicenseHistoryOrder) licenseHistoryEntry {
	orderID := order.ID
	amount := order.Total
	entry := licenseHistoryEntry{
		ID:       fmt.Sprintf("order-%d", order.ID),
		Source:   "order",
		OrderID:  &orderID,
		Amount:   &amount,
		Currency: order.Currency,
		At:       order.CreatedAt,
	}
	switch {
	case order.Status == store.OrderStatusCancelled:
		entry.EventType = "order_cancelled"
		entry.Title = fmt.Sprintf("Order #%d cancelled", order.ID)
		entry.Body = firstNonEmpty(order.Summary, orderPurposeLabel(order.Purpose))
		if order.CancelledAt != nil {
			entry.At = *order.CancelledAt
		}
	case order.Status == store.OrderStatusActive:
		if order.Kind == store.OrderKindRenewal {
			entry.EventType = store.LicenseEventRenewed
			entry.Title = fmt.Sprintf("Renewal completed · order #%d", order.ID)
		} else {
			entry.EventType = "order_completed"
			entry.Title = fmt.Sprintf("Order #%d completed", order.ID)
		}
		entry.Body = firstNonEmpty(order.Summary, orderPurposeLabel(order.Purpose))
		if order.ActivatedAt != nil {
			entry.At = *order.ActivatedAt
		} else if order.PaidAt != nil {
			entry.At = *order.PaidAt
		}
	case order.Status == store.OrderStatusAwaitingPayment || order.Status == store.OrderStatusDraft:
		entry.EventType = "order_open"
		if order.Kind == store.OrderKindRenewal {
			entry.Title = fmt.Sprintf("Renewal awaiting payment · order #%d", order.ID)
		} else {
			entry.Title = fmt.Sprintf("Order #%d awaiting payment", order.ID)
		}
		entry.Body = firstNonEmpty(order.InvoiceNo, order.Summary)
		if order.SubmittedAt != nil {
			entry.At = *order.SubmittedAt
		}
	default:
		entry.EventType = "order_progress"
		entry.Title = fmt.Sprintf("Order #%d · %s", order.ID, strings.ReplaceAll(order.Status, "_", " "))
		entry.Body = firstNonEmpty(order.Summary, orderPurposeLabel(order.Purpose))
		if order.PaidAt != nil {
			entry.At = *order.PaidAt
		} else if order.SubmittedAt != nil {
			entry.At = *order.SubmittedAt
		}
	}
	return entry
}

func buildLicenseHistorySummary(license store.License, events []store.LicenseEvent, orders []store.LicenseHistoryOrder) store.LicenseHistorySummary {
	summary := store.LicenseHistorySummary{
		OrderCount: len(orders),
		Currency:   "USD",
	}
	for _, order := range orders {
		if order.Currency != "" {
			summary.Currency = order.Currency
		}
		switch order.Status {
		case store.OrderStatusActive:
			summary.CompletedOrders++
			summary.TotalSpent += order.Total
		case store.OrderStatusCancelled:
			summary.CancelledOrders++
		}
		if order.Kind == store.OrderKindRenewal {
			summary.RenewalOrders++
		}
	}
	var first *time.Time
	for _, event := range events {
		switch event.EventType {
		case store.LicenseEventCancelled, "order_cancelled":
			summary.CancelEvents++
		case store.LicenseEventReactivated:
			summary.Reactivations++
		}
		at := event.EventAt
		if first == nil || at.Before(*first) {
			t := at
			first = &t
		}
	}
	if first != nil {
		summary.FirstLicensedAt = first.UTC().Format(time.RFC3339)
	} else if !license.CreatedAt.IsZero() {
		summary.FirstLicensedAt = license.CreatedAt.UTC().Format(time.RFC3339)
	}
	if len(events) > 0 {
		summary.LastEventAt = events[0].EventAt.UTC().Format(time.RFC3339)
		summary.LastEventType = events[0].EventType
	}
	return summary
}

func (svc *orderService) recordLicenseEvent(ctx context.Context, license store.License, eventType, title, body string) {
	if svc.orders == nil || license.ID <= 0 {
		return
	}
	event := store.LicenseEvent{
		LicenseID: license.ID,
		UserID:    license.UserID,
		Scope:     license.Scope,
		TargetID:  license.TargetID,
		EventType: eventType,
		OrderID:   license.OrderID,
		Title:     title,
		Body:      body,
		EventAt:   time.Now().UTC(),
	}
	if err := svc.orders.AppendLicenseEvent(ctx, event); err != nil {
		log.Printf("[api] license history: append license=%d type=%s: %v", license.ID, eventType, err)
	}
}

func (svc *orderService) backfillLicenseHistory(ctx context.Context, license store.License) error {
	orders, err := svc.orders.ListOrdersForTarget(ctx, license.UserID, license.Scope, license.TargetID)
	if err != nil {
		return err
	}
	name := firstNonEmpty(license.TargetName, fmt.Sprintf("%s #%d", license.Scope, license.TargetID))
	// Oldest → newest so the first activation is "activated" and later ones are reactivations.
	for i := len(orders) - 1; i >= 0; i-- {
		order := orders[i]
		at := order.CreatedAt
		if order.ActivatedAt != nil {
			at = *order.ActivatedAt
		} else if order.PaidAt != nil {
			at = *order.PaidAt
		} else if order.SubmittedAt != nil {
			at = *order.SubmittedAt
		}
		eventType := store.LicenseEventActivated
		title := fmt.Sprintf("Service activated via order #%d", order.ID)
		body := orderNotifySummary(order)
		priorActive := false
		for j := i + 1; j < len(orders); j++ {
			if orders[j].Status == store.OrderStatusActive || orders[j].ActivatedAt != nil {
				priorActive = true
				break
			}
		}
		if order.Kind == store.OrderKindRenewal {
			eventType = store.LicenseEventRenewed
			title = fmt.Sprintf("Service renewed via order #%d", order.ID)
		} else if priorActive {
			eventType = store.LicenseEventReactivated
			title = fmt.Sprintf("Service re-ordered via order #%d", order.ID)
		}
		if order.Status == store.OrderStatusCancelled {
			eventType = "order_cancelled"
			title = fmt.Sprintf("Order #%d cancelled", order.ID)
			if order.CancelledAt != nil {
				at = *order.CancelledAt
			}
		}
		orderID := order.ID
		_ = svc.orders.AppendLicenseEvent(ctx, store.LicenseEvent{
			LicenseID: license.ID,
			UserID:    license.UserID,
			Scope:     license.Scope,
			TargetID:  license.TargetID,
			EventType: eventType,
			OrderID:   &orderID,
			Title:     title,
			Body:      firstNonEmpty(body, name),
			EventAt:   at,
		})
	}
	if license.Status == store.LicenseStatusCancelled || license.CancelAtEnd {
		eventType := store.LicenseEventCancelled
		title := fmt.Sprintf("Service cancelled: %s", name)
		body := "Service ended."
		if license.CancelAtEnd && license.Status != store.LicenseStatusCancelled {
			eventType = store.LicenseEventCancelScheduled
			title = fmt.Sprintf("Cancellation scheduled: %s", name)
			body = fmt.Sprintf("Will end on %s.", license.CurrentPeriodEnd.UTC().Format("2 Jan 2006"))
		}
		_ = svc.orders.AppendLicenseEvent(ctx, store.LicenseEvent{
			LicenseID: license.ID,
			UserID:    license.UserID,
			Scope:     license.Scope,
			TargetID:  license.TargetID,
			EventType: eventType,
			OrderID:   license.OrderID,
			Title:     title,
			Body:      body,
			EventAt:   license.UpdatedAt,
		})
	}
	return nil
}

func licenseEventTitle(eventType, name string) string {
	switch eventType {
	case store.LicenseEventActivated:
		return "Service activated: " + name
	case store.LicenseEventReactivated:
		return "Service re-activated: " + name
	case store.LicenseEventCancelled:
		return "Service cancelled: " + name
	case store.LicenseEventCancelScheduled:
		return "Cancellation scheduled: " + name
	case store.LicenseEventResumed:
		return "Cancellation undone: " + name
	case store.LicenseEventRenewed:
		return "Service renewed: " + name
	default:
		return strings.TrimSpace(eventType + " · " + name)
	}
}
