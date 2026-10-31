//go:build cli || all

package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/pcapsink"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
)

// Global state for HTTP sniffer
var (
	httpParser        *Parser
	httpTracker       *RequestTracker
	httpAggregator    *RequestAggregator
	httpContentFilter *ContentFilter
	httpPacketSink    pipeline.PacketSink
	httpFactory       HTTPStreamFactory
	httpAssembler     *pipeline.ReassemblyEngine
	httpHandler       *cliHTTPHandler
)

// cliHTTPHandler processes HTTP messages for CLI output.
type cliHTTPHandler struct {
	quietMode   bool
	jsonEncoder *json.Encoder
}

// HandleHTTPMessage implements HTTPMessageHandler.
func (h *cliHTTPHandler) HandleHTTPMessage(metadata *types.HTTPMetadata, sessionID string, flow gopacket.Flow) {
	// Apply content filter if configured
	if httpContentFilter != nil && !httpContentFilter.Match(metadata) {
		return
	}

	// Track request/response correlation
	if httpTracker != nil {
		srcIP := flow.Src().String()
		dstIP := flow.Dst().String()
		srcPort := ""
		dstPort := ""
		// Extract ports from session ID if available
		if parts := strings.Split(sessionID, "-"); len(parts) == 2 {
			if srcParts := strings.Split(parts[0], ":"); len(srcParts) == 2 {
				srcPort = srcParts[1]
			}
			if dstParts := strings.Split(parts[1], ":"); len(dstParts) == 2 {
				dstPort = dstParts[1]
			}
		}

		if metadata.Type == "request" {
			httpTracker.TrackRequest(srcIP, dstIP, srcPort, dstPort, metadata)
			httpAggregator.RecordRequest(metadata)
		} else if metadata.Type == "response" {
			httpTracker.CorrelateResponse(srcIP, dstIP, srcPort, dstPort, metadata)
			httpAggregator.RecordResponse(metadata)
		}
	}

	// Create packet display
	pktDisplay := &types.PacketDisplay{
		Timestamp: time.Now(),
		SrcIP:     flow.Src().String(),
		DstIP:     flow.Dst().String(),
		Protocol:  "HTTP",
		Info:      httpParser.FormatInfo(metadata),
		NodeID:    "Local",
		HTTPData:  metadata,
		LinkType:  layers.LinkTypeEthernet,
	}

	// Print to console unless quiet mode
	if !h.quietMode {
		if h.jsonEncoder != nil {
			if err := h.jsonEncoder.Encode(pktDisplay); err != nil {
				logger.Error("Failed to encode packet as JSON", "error", err)
			}
		} else {
			printHTTPPacket(pktDisplay, metadata)
		}
	}
}

// StartHTTPSniffer starts the HTTP sniffer on the specified interfaces.
func StartHTTPSniffer(devices []pcaptypes.PcapInterface, filter string) {
	startHTTPSniffer(devices, filter, false)
}

func startHTTPSniffer(devices []pcaptypes.PcapInterface, filter string, isOffline bool) {
	err := withHTTPPacketSink(func() error {
		var consumeErr error
		processor := func(ch <-chan capture.PacketInfo) {
			kind := pipeline.SourceLiveCapture
			if isOffline {
				kind = pipeline.SourcePCAPReplay
			}
			consumeErr = consumeHTTPPass(context.Background(), ch, kind)
		}
		if isOffline {
			capture.RunOfflineOrdered(devices, filter, processor)
		} else {
			capture.RunWithSignalHandler(devices, filter, processor)
		}
		return consumeErr
	})
	if err != nil {
		logger.Error("HTTP capture failed", "error", err)
	}
}

// consumeHTTPPass creates analysis state for one capture pass and drains it
// before returning. The output sink belongs to the surrounding replay session.
func consumeHTTPPass(parentCtx context.Context, packetChan <-chan capture.PacketInfo, kind pipeline.SourceKind) (err error) {
	httpTracker = nil
	httpContentFilter = nil
	defer cleanup()
	// Initialize parser
	httpParser = NewParser()

	// Initialize tracker
	if viper.GetBool("http.track_requests") {
		httpTracker = NewRequestTracker(DefaultTrackerConfig())
	}

	// Create aggregator for statistics
	httpAggregator = NewRequestAggregator(10000)

	// Initialize content filter
	filterConfig := buildContentFilterConfig()
	if filterConfig.hasFilters() {
		httpContentFilter = NewContentFilter(filterConfig)
		logger.Info("HTTP content filter enabled")
	}

	// Create CLI handler
	quietMode := viper.GetBool("sniff.quiet")
	format := viper.GetString("sniff.format")
	httpHandler = &cliHTTPHandler{
		quietMode: quietMode,
	}
	if format == "json" {
		httpHandler.jsonEncoder = json.NewEncoder(os.Stdout)
	}

	// Create TCP reassembly factory
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	factoryConfig := DefaultHTTPStreamFactoryConfig()

	// Configure ports from viper
	if ports := viper.GetIntSlice("http.ports"); len(ports) > 0 {
		factoryConfig.ServerPorts = make([]uint16, len(ports))
		for i, p := range ports {
			factoryConfig.ServerPorts[i] = uint16(p)
		}
	}

	factoryConfig.CaptureBody = viper.GetBool("http.capture_body")
	if maxSize := viper.GetInt("http.max_body_size"); maxSize > 0 {
		factoryConfig.MaxBodySize = maxSize
	}

	httpFactory = NewHTTPStreamFactory(ctx, httpHandler, factoryConfig)

	// Create assembler
	var factory pipeline.StreamFactory = httpFactory
	if kind == pipeline.SourcePCAPReplay {
		factory = &replayHTTPFactory{HTTPStreamFactory: httpFactory}
	}
	httpAssembler = pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())

	asm := httpAssembler
	go func() {
		if err := asm.Run(ctx); err != nil {
			logger.Error("HTTP reassembly engine stopped", "error", err)
		}
	}()

	defer func() {
		err = errors.Join(err, asm.Close())
		printStatistics()
	}()
	for {
		select {
		case <-parentCtx.Done():
			return parentCtx.Err()
		case info, ok := <-packetChan:
			if !ok {
				return nil
			}
			env := captureadapter.FromPacketInfo(info, kind)
			processHTTPEnvelope(env, asm)
		}
	}
}

func withHTTPPacketSink(run func() error) (err error) {
	httpPacketSink = nil
	if path := viper.GetString("http.write_file"); path != "" {
		httpPacketSink, err = pcapsink.New(path)
		if err != nil {
			return fmt.Errorf("create HTTP output file: %w", err)
		}
	}
	defer func() {
		if httpPacketSink != nil {
			err = errors.Join(err, httpPacketSink.Close(context.Background()))
			httpPacketSink = nil
		}
	}()
	return run()
}

func processHTTPEnvelope(env *pipeline.PacketEnvelope, asm *pipeline.ReassemblyEngine) {
	pktInfo := captureadapter.ToPacketInfo(env)
	packet := pktInfo.Packet

	// Feed TCP packets to assembler
	netLayer := packet.NetworkLayer()
	if netLayer == nil {
		return
	}

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return
	}

	if _, ok := tcpLayer.(*layers.TCP); !ok {
		return
	}

	// Feed to assembler for reassembly
	if err := asm.Assemble(env); err != nil {
		logger.Error("Failed to assemble HTTP TCP packet", "error", err)
	}

	// Write to PCAP if configured
	if httpPacketSink != nil {
		if result := httpPacketSink.HandlePacket(context.Background(), env); result.Err != nil {
			logger.Error("HTTP PCAP sink failed", "outcome", result.Outcome, "error", result.Err)
		}
	}
}

// buildContentFilterConfig builds content filter config from viper.
func buildContentFilterConfig() ContentFilterConfig {
	return ContentFilterConfig{
		HostPatterns:        viper.GetStringSlice("http.host_patterns"),
		URLPatterns:         viper.GetStringSlice("http.url_patterns"),
		Methods:             viper.GetStringSlice("http.methods"),
		StatusCodes:         viper.GetStringSlice("http.status_codes"),
		UserAgentPatterns:   viper.GetStringSlice("http.user_agent_patterns"),
		ContentTypePatterns: viper.GetStringSlice("http.content_type_patterns"),
		Keywords:            viper.GetStringSlice("http.keywords"),
		CaptureBody:         viper.GetBool("http.capture_body"),
	}
}

// hasFilters returns true if any filters are configured.
func (c ContentFilterConfig) hasFilters() bool {
	return len(c.HostPatterns) > 0 ||
		len(c.URLPatterns) > 0 ||
		len(c.Methods) > 0 ||
		len(c.StatusCodes) > 0 ||
		len(c.UserAgentPatterns) > 0 ||
		len(c.ContentTypePatterns) > 0 ||
		len(c.Keywords) > 0
}

// cleanup releases resources.
func cleanup() {
	if httpTracker != nil {
		httpTracker.Close()
	}
}

// printHTTPPacket prints an HTTP packet to the console.
func printHTTPPacket(pkt *types.PacketDisplay, metadata *types.HTTPMetadata) {
	timestamp := pkt.Timestamp.Format("15:04:05.000")

	var direction string
	if metadata.IsServer {
		direction = "<-"
	} else {
		direction = "->"
	}

	// Format status for responses
	var statusStr string
	if metadata.Type == "response" {
		statusStr = fmt.Sprintf("%d %s", metadata.StatusCode, metadata.StatusReason)
	} else {
		statusStr = fmt.Sprintf("%s %s", metadata.Method, metadata.Path)
	}

	// Add host
	var hostStr string
	if metadata.Host != "" {
		hostStr = fmt.Sprintf(" [%s]", metadata.Host)
	}

	// Add RTT if correlated
	var rttStr string
	if metadata.CorrelatedResponse && metadata.RequestResponseTimeMs > 0 {
		rttStr = fmt.Sprintf(" (%dms)", metadata.RequestResponseTimeMs)
	}

	// Add content type
	var ctStr string
	if metadata.ContentType != "" {
		ctStr = fmt.Sprintf(" %s", metadata.ContentType)
	}

	fmt.Printf("%s %s %s %s  %s%s%s%s\n",
		timestamp,
		pkt.SrcIP,
		direction,
		pkt.DstIP,
		statusStr,
		hostStr,
		rttStr,
		ctStr,
	)
}

// StartLiveHTTPSniffer starts HTTP capture on live network interfaces.
func StartLiveHTTPSniffer(interfaces, filter string) {
	capture.StartLiveSniffer(interfaces, filter, func(devices []pcaptypes.PcapInterface, filter string) {
		startHTTPSniffer(devices, filter, false)
	})
}

// StartOfflineHTTPSniffer starts HTTP capture from a PCAP file.
func StartOfflineHTTPSniffer(readFiles []string, filter string) {
	if err := StartOfflineHTTPSnifferWithReplay(context.Background(), readFiles, filter, capture.OfflineReplayOptions{Count: 1}); err != nil {
		logger.Error("Offline HTTP capture failed", "error", err)
	}
}

// StartOfflineHTTPSnifferWithReplay retains output for the full replay session
// and creates fresh protocol state for each pass.
func StartOfflineHTTPSnifferWithReplay(ctx context.Context, readFiles []string, filter string, opts capture.OfflineReplayOptions) error {
	return withHTTPPacketSink(func() error {
		var replayErr error
		openErr := capture.StartOfflineSnifferOrdered(readFiles, filter, func(devices []pcaptypes.PcapInterface, filter string) {
			replayErr = capture.RunOfflineOrderedRepeated(ctx, devices, filter, opts, func(ctx context.Context, ch <-chan capture.PacketInfo) error {
				return consumeHTTPPass(ctx, ch, pipeline.SourcePCAPReplay)
			})
		})
		return errors.Join(openErr, replayErr)
	})
}

// printStatistics prints capture statistics.
func printStatistics() {
	fmt.Println("\n--- HTTP Capture Statistics ---")

	// Tracker stats
	if httpTracker != nil {
		stats := httpTracker.Stats()
		fmt.Printf("\nRequest/Response Tracking:\n")
		fmt.Printf("  Total Requests:  %d\n", stats.TotalRequests)
		fmt.Printf("  Total Responses: %d\n", stats.TotalResponses)
		fmt.Printf("  Correlated:      %d\n", stats.CorrelatedCount)
		fmt.Printf("  Uncorrelated:    %d\n", stats.UncorrelatedCount)
		fmt.Printf("  Expired:         %d\n", stats.ExpiredCount)
	}

	// Aggregator stats
	if httpAggregator != nil {
		// Top hosts
		topHosts := httpAggregator.GetTopHosts(10)
		if len(topHosts) > 0 {
			fmt.Println("\nTop Hosts:")
			for i, stats := range topHosts {
				fmt.Printf("  %d. %s - %d requests\n",
					i+1, stats.Host, stats.RequestCount)
			}
		}

		// Top paths
		topPaths := httpAggregator.GetTopPaths(10)
		if len(topPaths) > 0 {
			fmt.Println("\nTop Paths:")
			for i, stats := range topPaths {
				errCount := stats.Status4xx + stats.Status5xx
				fmt.Printf("  %d. %s - %d requests, %d errors",
					i+1, stats.Path, stats.RequestCount, errCount)
				if stats.AvgResponseTimeMs > 0 {
					fmt.Printf(", avg: %dms", stats.AvgResponseTimeMs)
				}
				fmt.Println()
			}
		}
	}
}
