package api

import (
	"context"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

// edgeLayers is an edge's licenses split by layer. Either may be nil.
type edgeLayers struct {
	l4, l7 *store.License
}

func splitEdgeLicenses(licenses []store.License) edgeLayers {
	var out edgeLayers
	for i := range licenses {
		license := licenses[i]
		switch license.Layer {
		case store.LicenseLayerL4:
			out.l4 = &license
		case store.LicenseLayerL7:
			out.l7 = &license
		}
	}
	return out
}

func (e edgeLayers) get(layer string) *store.License {
	switch layer {
	case store.LicenseLayerL4:
		return e.l4
	case store.LicenseLayerL7:
		return e.l7
	}
	return nil
}

func (e edgeLayers) any() bool { return e.l4 != nil || e.l7 != nil }

// covers reports whether the layer has an active or past-due license.
func (e edgeLayers) covers(layer string) bool {
	license := e.get(layer)
	return license != nil && licenseStillCovers(*license)
}

func (e edgeLayers) coversAny() bool {
	return e.covers(store.LicenseLayerL4) || e.covers(store.LicenseLayerL7)
}

// coversOrderEdge reports whether every layer an order edge asks for is covered.
func (e edgeLayers) coversOrderEdge(edge store.OrderEdge) bool {
	for _, layer := range orderEdgeLayers(edge) {
		if !e.covers(layer) {
			return false
		}
	}
	return true
}

// coveredLabel names the covered layers, e.g. "L7" or "L4+L7".
func (e edgeLayers) coveredLabel() string {
	return layersLabel(e.covers(store.LicenseLayerL4), e.covers(store.LicenseLayerL7))
}

// lockedMessage returns a lock message when every recorded layer is expired or
// cancelled, so the edge as a whole is locked.
func (e edgeLayers) lockedMessage() (bool, string) {
	if !e.any() {
		return false, ""
	}
	message := ""
	for _, license := range []*store.License{e.l4, e.l7} {
		if license == nil {
			continue
		}
		locked, msg := licenseLocked(*license)
		if !locked {
			return false, ""
		}
		message = msg
	}
	return true, message
}

// deployType is the license_type the edge's license file carries: the union of
// its recorded layers. Expired or cancelled layers stay in it, because an
// ended license locks configuration but does not stop traffic.
func (e edgeLayers) deployType(extra ...string) string {
	hasL4, hasL7 := e.l4 != nil, e.l7 != nil
	for _, layer := range extra {
		hasL4 = hasL4 || layer == store.LicenseLayerL4
		hasL7 = hasL7 || layer == store.LicenseLayerL7
	}
	return deployTypeFor(hasL4, hasL7)
}

// latestEnd is the latest period end of the edge's layers: the expiry written
// into its license file, which covers every layer it carries.
func (e edgeLayers) latestEnd() time.Time {
	var end time.Time
	for _, license := range []*store.License{e.l4, e.l7} {
		if license != nil && license.CurrentPeriodEnd.After(end) {
			end = license.CurrentPeriodEnd
		}
	}
	return end
}

func deployTypeFor(hasL4, hasL7 bool) string {
	switch {
	case hasL4 && hasL7:
		return store.LicenseKindUnified
	case hasL7:
		return store.LicenseKindL7
	case hasL4:
		return store.LicenseKindL4
	}
	return ""
}

func layersLabel(hasL4, hasL7 bool) string {
	parts := make([]string, 0, 2)
	if hasL4 {
		parts = append(parts, "L4")
	}
	if hasL7 {
		parts = append(parts, "L7")
	}
	if len(parts) == 0 {
		return "no layer"
	}
	return strings.Join(parts, "+")
}

// orderEdgeLayers lists the layers an order edge asks for; an edge with neither
// box ticked is an L4 edge, as before.
func orderEdgeLayers(edge store.OrderEdge) []string {
	layers := make([]string, 0, 2)
	if edge.L4 || !edge.L7 {
		layers = append(layers, store.LicenseLayerL4)
	}
	if edge.L7 {
		layers = append(layers, store.LicenseLayerL7)
	}
	return layers
}

// orderEdgeDeployType is the license_type deployed for a new order edge.
func orderEdgeDeployType(edge store.OrderEdge) string {
	return deployTypeFor(edge.L4 || !edge.L7, edge.L7)
}

func layerKind(layer string) string {
	if layer == store.LicenseLayerL7 {
		return store.LicenseKindL7
	}
	return store.LicenseKindL4
}

// loadEdgeLayers reads an edge's layer licenses.
func loadEdgeLayers(ctx context.Context, orders store.OrderStore, serverID int64) (edgeLayers, error) {
	licenses, err := orders.EdgeLicenses(ctx, serverID)
	if err != nil {
		return edgeLayers{}, err
	}
	return splitEdgeLicenses(licenses), nil
}
