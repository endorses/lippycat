//go:build hunter || tap || all

package email

import (
	"log/slog"

	"github.com/endorses/lippycat/internal/pkg/logger"
)

// logBufferStats samples only when debug output is enabled. Callers must release
// ingress and store locks before logging: output I/O cannot own those boundaries.
// The snapshot contains fixed counters/gauges, never session or message content.
func (p *EmailPacketProcessor) logBufferStats(phase string) {
	if !logger.Enabled(slog.LevelDebug) {
		return
	}
	stats := p.GetBufferStats()
	logger.Debug("SMTP buffer stats", "phase", phase, "buffer_stats", stats)
}
