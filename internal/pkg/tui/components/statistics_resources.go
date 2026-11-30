//go:build tui || all

package components

import (
	"math"

	"github.com/endorses/lippycat/api/gen/management"
)

type hunterResourceTotals struct {
	cpuAverage       float64
	cpuSamples       int
	rss              uint64
	rssSamples       int
	rssOverflow      bool
	finiteRSS        uint64
	finiteLimit      uint64
	finiteSamples    int
	pressureOverflow bool
}

func (r *hunterResourceTotals) hasRSS() bool {
	return r.rssSamples > 0 && !r.rssOverflow
}

func (r *hunterResourceTotals) hasMemoryPressure() bool {
	return r.finiteSamples > 0 && !r.pressureOverflow
}

func (r *hunterResourceTotals) add(hunter HunterInfo) {
	if hunter.StatsUnavailable || hunter.SourceStatsReported != nil && !*hunter.SourceStatsReported {
		return
	}
	// A positive legacy reading can be displayed without a timestamp. The
	// proto default of zero needs a sample timestamp to qualify as measured.
	cpu := hunter.CPUPercent
	if cpu >= 0 && !math.IsInf(cpu, 0) && (cpu > 0 || hunter.MetricsSampleTimeNS > 0) {
		r.cpuSamples++
		r.cpuAverage += (cpu - r.cpuAverage) / float64(r.cpuSamples)
	}

	legacyRSS := !hunter.MemoryRSSAvailable && hunter.MemoryLimitState == management.MemoryLimitState_MEMORY_LIMIT_UNAVAILABLE && hunter.MemoryRSSBytes > 0
	if !hunter.MemoryRSSAvailable && !legacyRSS {
		return
	}
	var valid bool
	r.rss, valid = checkedDiagnosticSum(r.rss, hunter.MemoryRSSBytes)
	r.rssOverflow = r.rssOverflow || !valid
	r.rssSamples++

	if hunter.MemoryLimitBytes == 0 || hunter.MemoryLimitState != management.MemoryLimitState_MEMORY_LIMIT_FINITE && !legacyRSS {
		return
	}
	r.finiteRSS, valid = checkedDiagnosticSum(r.finiteRSS, hunter.MemoryRSSBytes)
	r.pressureOverflow = r.pressureOverflow || !valid
	r.finiteLimit, valid = checkedDiagnosticSum(r.finiteLimit, hunter.MemoryLimitBytes)
	r.pressureOverflow = r.pressureOverflow || !valid
	r.finiteSamples++
}
