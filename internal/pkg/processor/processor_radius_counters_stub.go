//go:build (processor || tap || all) && !li

package processor

func newRadiusDeliveryStats(bool) radiusDeliveryStats { return radiusDeliveryStats{} }
