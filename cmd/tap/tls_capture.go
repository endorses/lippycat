//go:build tap || all

package tap

import (
	"context"
	"errors"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/tls"
)

// tapTLSProtocolPassFactory shares framing and contributor selection with the
// hunter while publishing into the existing local source/processor boundary.
func tapTLSProtocolPassFactory(s *source.LocalSource, af *hunter.ApplicationFilter, config tapTLSConfig) tapCapturePassFactory {
	config.Native.Ports = slices.Clone(config.Native.Ports)
	config.Selectors.SNIPatterns = slices.Clone(config.Selectors.SNIPatterns)
	config.Selectors.JA3Hashes = slices.Clone(config.Selectors.JA3Hashes)
	config.Selectors.JA3SHashes = slices.Clone(config.Selectors.JA3SHashes)
	config.Selectors.JA4Fingerprints = slices.Clone(config.Selectors.JA4Fingerprints)
	return func(ctx context.Context) (tapCapturePass, error) {
		cfg := config.Native
		cfg.ObservationClock = observationclock.NewLive(nil)
		if s.IsFiniteReplay() {
			cfg.ObservationClock = observationclock.NewReplay()
		}
		provider := hunter.NewTLSPacketSelectionProvider(af, tls.NewContentFilter(config.Selectors), func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
			err := s.PublishRetainedPacket(info, metadata, validate, release)
			if errors.Is(err, source.ErrRetainedSelectionRejected) {
				return errors.Join(tls.ErrPacketSelectionRejected, err)
			}
			return err
		}, s.RecordNativeAnalysisLoss)
		owner, err := tls.NewPacketProcessor(ctx, provider, cfg)
		if err != nil {
			return tapCapturePass{}, err
		}
		if err := s.SetNativePacketProcessor(owner); err != nil {
			owner.Close()
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: func() error { owner.Close(); return nil }}, nil
	}
}
