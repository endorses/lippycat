//go:build linux

package admissionintegration

import (
	"context"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/capture/ebpfadmission"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
)

func (s *Session) initTelemetry(ctx context.Context, backend *ebpfadmission.Backend) error {
	telemetry := &sessionTelemetry{counters: backend.KernelCounters, diagnostics: mediaadmission.NewDiagnostics(s.Config.OwnerCapacity, s.Config.MissingMediaInterval), last: make(map[mediaadmission.DomainID]mediaadmission.State)}
	telemetry.evidence.Capacity = s.Config.ShadowEvidenceCapacity
	telemetry.evidence.SampleEvery = s.Config.ShadowSampleEvery
	s.telemetry = telemetry
	if s.Config.Mode != mediaadmission.ModeShadow {
		if s.Config.Enabled {
			telemetry.clock = newSessionClock()
		}
		return nil
	}
	telemetry.correlator = mediaadmission.NewSampledShadowCorrelator(s.Config.ShadowEvidenceCapacity, s.Config.OwnerCapacity, uint64(s.Config.PendingTTL), s.Config.ShadowSampleEvery)
	reader, err := backend.DecisionReader()
	if err != nil {
		return err
	}
	if s.Config.Enabled {
		telemetry.clock = newSessionClock()
	}
	telemetry.initializeEvidenceReaderCounters()
	telemetry.done = make(chan struct{})
	var once sync.Once
	var closeErr error
	telemetry.stop = func() error { once.Do(func() { closeErr = reader.Close() }); return closeErr }
	go func() {
		select {
		case <-ctx.Done():
			if err := telemetry.stop(); err != nil {
				logger.Error("Failed to close admission evidence reader", "error", err)
			}
		case <-telemetry.done:
		}
	}()
	go func() {
		defer close(telemetry.done)
		for {
			record, err := reader.Read()
			if err != nil {
				telemetry.handleEvidenceReadError(err)
				return
			}
			telemetry.handleEvidenceRecord(record.RawSample, s.Config.ShadowEvidenceCapacity)
		}
	}()
	return nil
}
