//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
)

// Deferred native construction follows fresh access publication and precedes
// remote policy installation and producer construction. Registration uses the
// configured dormant catalog; the concrete path must confirm that same catalog
// before it can process any packet. It never renews registration or authority.
func (h *Hunter) preparePacketProduction(ctx context.Context) (result error) {
	h.packetProductionMu.Lock()
	defer h.packetProductionMu.Unlock()
	defer func() {
		if result != nil && !onlyCancellation(result) && !errors.Is(result, packetspool.ErrDestinationBlocked) {
			h.failTerminal(fmt.Errorf("prepare hunter packet production: %w", result))
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.packetProductionPrepared.Load() || !h.packetDestinationProductionAllowed() {
		return h.terminalError()
	}
	if err := h.initializeOwnedHTTPProcessor(ctx); err != nil {
		return err
	}
	if err := h.activateCaptureProtocolPass(ctx); err != nil {
		return err
	}
	if err := h.validateFiniteProcessor(); err != nil {
		return err
	}
	_, err := h.finalizeFilterCapabilities()
	if err != nil {
		return err
	}
	if !slices.Equal(h.packetStartupFilterTypes, h.config.SupportedFilterTypes) {
		return errors.New("deferred native capture capabilities differ from the registered catalog")
	}
	if !h.packetDestinationProductionAllowed() {
		return errors.Join(packetspool.ErrDestinationBlocked, h.terminalError())
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.config.EventAnalysis.EffectiveDNS().DetectTunneling && h.dnsProcessor == nil {
		h.dnsProcessor = NewDNSProcessorWithObservationClock(true, h.packetStartupClock)
	}
	producer, err := h.newReliablePacketProducer()
	if err != nil {
		return fmt.Errorf("start authenticated raw producer: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, producer.Close())
	}
	if !h.packetDestinationProductionAllowed() {
		return errors.Join(packetspool.ErrDestinationBlocked, producer.Close(), h.terminalError())
	}
	h.installReliablePacketProducer(producer)
	h.launchReliablePacketProducer(producer)
	h.startPacketAuthorityWatcher()
	h.packetProductionPrepared.Store(true)
	close(h.packetProductionReady)
	return nil
}

func (h *Hunter) packetAccessPreparation() func(context.Context) error {
	if h.packetSpool == nil {
		return nil
	}
	return h.preparePacketProduction
}

func (h *Hunter) packetAccessFactory() func(data.DataService_StreamPacketsClient) (connection.PacketAccessAttempt, error) {
	if h.packetSpool == nil {
		return nil
	}
	return h.preparePacketAccess
}
