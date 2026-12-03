//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/email"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
)

func (h *Hunter) initializeOwnedHTTPProcessor(ctx context.Context) error {
	if h.config.HTTPPacketProcessorFactory == nil || h.ownedHTTPProcessor != nil {
		return nil
	}
	if err := h.captureProtocolSetupAllowed(); err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lifetime := h.ctx
	if lifetime == nil {
		lifetime = ctx
	}
	ownerCtx, cancel := context.WithCancel(lifetime)
	unlink := context.AfterFunc(ctx, cancel)
	processor, err := h.config.HTTPPacketProcessorFactory(ownerCtx, h)
	if !unlink() {
		err = errors.Join(err, ctx.Err())
	}
	err = errors.Join(err, ctx.Err(), lifetime.Err(), h.captureProtocolSetupAllowed())
	if err != nil {
		cancel()
		if processor != nil {
			processor.Close()
		}
		return fmt.Errorf("initialize HTTP packet processor: %w", err)
	}
	if processor == nil {
		cancel()
		return errors.New("HTTP packet processor factory returned nil")
	}
	if !h.packetDestinationProductionAllowed() {
		cancel()
		processor.Close()
		return packetspool.ErrDestinationBlocked
	}
	h.ownedHTTPCancel = cancel
	h.ownedHTTPProcessor = processor
	h.SetPacketProcessor(processor)
	return nil
}

// A zero is meaningful only after an installed packet owner reports into this collector.
func (h *Hunter) enableReportingPacketAnalysisOwner(processor forwarding.PacketProcessor) {
	var reportsHere bool
	switch p := processor.(type) {
	case interface {
		HTTPPacketLossReporter() httpcapture.HTTPLossReporter
	}:
		reportsHere = p.HTTPPacketLossReporter() == h
	case interface {
		EmailPacketLossReporter() email.EmailLossReporter
	}:
		reportsHere = p.EmailPacketLossReporter() == h
	case interface {
		TLSPacketLossReporter() tlscapture.PacketLossReporter
	}:
		reportsHere = p.TLSPacketLossReporter() == h
	}
	if reportsHere {
		h.statsCollector.EnablePacketAnalysisLoss()
	}
}

// HTTP is admitted only by a concrete retained-packet or completed-event path.
// Provider strings alone cannot grant completed-message matching capability.
func (h *Hunter) hasConcreteHTTPSelection() bool {
	processor, ok := h.packetProcessor.(*httpcapture.HTTPPacketProcessor)
	return ok && processor != nil && h.config.ForwardMode != "events" ||
		h.httpEventSelector != nil && h.config.HTTPEvents != nil && h.config.ForwardMode == "events"
}

func (h *Hunter) closeOwnedHTTPProcessor() {
	if h.ownedHTTPCancel != nil {
		h.ownedHTTPCancel()
	}
	if h.ownedHTTPProcessor != nil {
		h.ownedHTTPProcessor.Close()
	}
}

func concreteCaptureFilterCatalog(requested []string, voip, radius, matcher, http bool) []string {
	return sharedfilter.CaptureFilterCatalogWithHTTP(requested, voip, radius, matcher, http)
}

// finalizeFilterCapabilities reconciles the concrete packet path before capture
// opens or registration advertises selectors. An incompatible cached candidate
// fails startup without silently removing its desired selectors.
func (h *Hunter) finalizeFilterCapabilities() (bool, error) {
	if h.config.SMTPEvents != nil && (h.smtpEventSelector == nil || h.packetProcessor != nil) {
		return false, fmt.Errorf("SMTP event selection requires its completed-message analysis path")
	}
	if h.config.TLSEvents != nil && (h.tlsEventSelector == nil || h.packetProcessor != nil) {
		return false, fmt.Errorf("TLS event selection requires its completed-message analysis path")
	}
	if h.config.DNSEvents != nil && (h.dnsEventSelector == nil || h.packetProcessor != nil) {
		return false, fmt.Errorf("DNS event selection requires its completed-message analysis path")
	}
	if h.config.HTTPEvents != nil && (h.httpEventSelector == nil || h.packetProcessor != nil) {
		return false, fmt.Errorf("HTTP event selection requires its completed-message analysis path")
	}
	_, receivesApplicationFilter := h.packetProcessor.(forwarding.ApplicationFilterReceiver)
	provider, providesFilterTypes := h.packetProcessor.(forwarding.CaptureFilterTypeProvider)
	applicationMatcher := h.applicationFilter != nil && (h.packetProcessor == nil || receivesApplicationFilter || providesFilterTypes)
	radiusIngress := !h.config.VoIPMode && h.applicationFilter != nil && h.packetProcessor == nil && h.httpEventSelector == nil && h.dnsEventSelector == nil && h.tlsEventSelector == nil && h.smtpEventSelector == nil
	httpEnabled := h.hasConcreteHTTPSelection()
	requested := h.config.SupportedFilterTypes
	if httpEnabled {
		requested = h.requestedFilterTypes
	}
	catalog := concreteCaptureFilterCatalog(requested, h.config.VoIPMode, radiusIngress, applicationMatcher, httpEnabled)
	if h.config.SMTPEvents != nil {
		catalog = smtpEventFilterCatalog(h.requestedFilterTypes)
	}
	if h.config.DNSEvents != nil {
		catalog = dnsEventFilterCatalog(h.requestedFilterTypes)
	}
	if h.config.TLSEvents != nil {
		catalog = tlsEventFilterCatalog(h.requestedFilterTypes)
	}
	if providesFilterTypes {
		// A concrete selector may implement completed-message matching without
		// receiving packet-local ApplicationFilter callbacks. Its claims only narrow
		// the requested/default catalog; they never create custom RADIUS ingress.
		names := provider.SupportedCaptureFilterTypes()
		if names == nil {
			names = []string{}
		}
		concrete := concreteCaptureFilterCatalog(names, h.config.VoIPMode, false, true, httpEnabled)
		supported := make(map[string]bool, len(concrete))
		for _, name := range concrete {
			supported[name] = true
		}
		intersection := make([]string, 0, len(catalog))
		for _, name := range catalog {
			if supported[name] {
				intersection = append(intersection, name)
			}
		}
		catalog = intersection
	}
	if h.applicationFilter != nil {
		if err := h.applicationFilter.SetHTTPSelectionEnabled(httpEnabled); err != nil {
			return false, err
		}
	}
	if err := h.filterManager.SetHTTPSelectionEnabled(httpEnabled); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	if err := h.filterManager.SetSupportedFilterTypes(catalog); err != nil {
		return false, fmt.Errorf("installed filter policy is unsupported by the capture path: %w", err)
	}
	h.config.SupportedFilterTypes = catalog
	return radiusIngress, nil
}
