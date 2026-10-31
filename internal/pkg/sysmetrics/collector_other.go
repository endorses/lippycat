//go:build !linux

package sysmetrics

// platformCollector holds non-Linux state (minimal).
type platformCollector struct{}

func (c *collector) initPlatform() {}

// Go runtime heap/system allocation is not a resident-set measurement. Until a
// platform RSS implementation exists, retain explicit unavailable samples.
func (c *collector) collectPlatform() Metrics {
	return Metrics{CPUPercent: -1}
}
