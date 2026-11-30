//go:build tui || all

package tui

import (
	"sync"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
)

const backgroundQueueSize = 1000

type DNSPacketResultMsg struct {
	Generation uint64
	Packet     types.PacketDisplay
}
type HTTPPacketResultMsg struct {
	Generation uint64
	Packet     types.PacketDisplay
}
type EmailPacketResultMsg struct {
	Generation uint64
	Packet     types.PacketDisplay
}
type LocalCallPacketResultMsg struct {
	Generation uint64
	Packet     types.PacketDisplay
}
type backgroundProcessorStoppedMsg struct{}

type backgroundPacket struct {
	packet     types.PacketDisplay
	linkType   layers.LinkType
	generation uint64
}

// BackgroundProcessor parses immutable packet snapshots and publishes results.
// It never mutates Bubble Tea components.
type BackgroundProcessor struct {
	packetChan       chan backgroundPacket
	resultChan       chan tea.Msg
	done             chan struct{}
	stopOnce         sync.Once
	wg               sync.WaitGroup
	generation       atomic.Uint64
	packetsProcessed atomic.Int64
	packetsDropped   atomic.Int64
	resultsDropped   atomic.Int64
}

func NewBackgroundProcessor() *BackgroundProcessor {
	bp := &BackgroundProcessor{packetChan: make(chan backgroundPacket, backgroundQueueSize), resultChan: make(chan tea.Msg, backgroundQueueSize), done: make(chan struct{})}
	bp.generation.Store(1)
	bp.wg.Add(1)
	go bp.run()
	return bp
}

// BeginGeneration invalidates results already in flight. Component selection
// and call aggregation belong to Model.Update; the background worker needs no
// references to mutable UI state.
func (bp *BackgroundProcessor) BeginGeneration() uint64 { return bp.generation.Add(1) }
func (bp *BackgroundProcessor) Generation() uint64      { return bp.generation.Load() }

func (bp *BackgroundProcessor) Submit(packet components.PacketDisplay, linkType layers.LinkType) {
	item := backgroundPacket{packet: cloneBackgroundPacket(types.PacketDisplay(packet)), linkType: linkType, generation: bp.generation.Load()}
	select {
	case <-bp.done:
		bp.packetsDropped.Add(1)
	case bp.packetChan <- item:
	default:
		bp.packetsDropped.Add(1)
	}
}

func (bp *BackgroundProcessor) SubmitBatch(packets []components.PacketDisplay, linkType layers.LinkType) {
	for i := range packets {
		packetLink := packets[i].LinkType
		// Legacy callers can omit link metadata. File facts make NULL (zero)
		// an explicitly supplied link type rather than an absent value.
		if packetLink == 0 && packets[i].FileFacts == nil {
			packetLink = linkType
		}
		bp.Submit(packets[i], packetLink)
	}
}

func (bp *BackgroundProcessor) WaitForResult() tea.Cmd {
	return func() tea.Msg {
		select {
		case msg := <-bp.resultChan:
			return msg
		case <-bp.done:
			return backgroundProcessorStoppedMsg{}
		}
	}
}

func (bp *BackgroundProcessor) Stop() { bp.stopOnce.Do(func() { close(bp.done) }); bp.wg.Wait() }
func (bp *BackgroundProcessor) Stats() (processed, dropped int64) {
	return bp.packetsProcessed.Load(), bp.packetsDropped.Load()
}
func (bp *BackgroundProcessor) ResultDrops() int64 { return bp.resultsDropped.Load() }

func (bp *BackgroundProcessor) run() {
	defer bp.wg.Done()
	for {
		select {
		case <-bp.done:
			return
		case item := <-bp.packetChan:
			bp.processPacket(item)
			bp.packetsProcessed.Add(1)
		}
	}
}

func (bp *BackgroundProcessor) publish(msg tea.Msg) {
	select {
	case <-bp.done:
		return
	case bp.resultChan <- msg:
	default:
		bp.resultsDropped.Add(1)
	}
}

func (bp *BackgroundProcessor) processPacket(item backgroundPacket) {
	packet := item.packet
	raw, link := packet.RawData, item.linkType
	needsRaw := packet.Protocol == "DNS" && packet.DNSData == nil || packet.Protocol == "HTTP" && packet.HTTPData == nil
	if needsRaw && len(raw) > 0 && packet.ViewRecipe != nil {
		view, err := packetview.Apply(raw, link, *packet.ViewRecipe)
		if err != nil || view.Status != packetview.Terminal {
			// A refused/opaque view cannot authorize parsing the physical
			// outer packet as the claimed effective application protocol.
			raw = nil
		} else {
			raw, link = view.Packet.Data(), view.LinkType
		}
	}
	switch packet.Protocol {
	case "DNS":
		if packet.DNSData == nil && len(raw) > 0 {
			packet.DNSData = parseDNSFromRawData(raw, link)
		}
		if packet.DNSData != nil {
			bp.publish(DNSPacketResultMsg{item.generation, packet})
		}
	case "HTTP":
		if packet.HTTPData == nil && len(raw) > 0 {
			packet.HTTPData = parseHTTPFromRawData(raw, link)
		}
		if packet.HTTPData != nil {
			bp.publish(HTTPPacketResultMsg{item.generation, packet})
		}
	}
	if packet.EmailData != nil {
		bp.publish(EmailPacketResultMsg{item.generation, packet})
	}
	if packet.Protocol == "SIP" || packet.Protocol == "RTP" {
		bp.publish(LocalCallPacketResultMsg{item.generation, packet})
	}
}

func cloneBackgroundPacket(packet types.PacketDisplay) types.PacketDisplay {
	packet.RawData = append([]byte(nil), packet.RawData...)
	if packet.ViewRecipe != nil {
		recipe := packet.ViewRecipe.Clone()
		packet.ViewRecipe = &recipe
	}
	if packet.FileFacts != nil {
		facts := *packet.FileFacts
		if facts.ViewRecipe != nil {
			recipe := facts.ViewRecipe.Clone()
			facts.ViewRecipe = &recipe
		}
		facts.OriginalCapture.AncillaryData = nil
		facts.EffectiveCapture.AncillaryData = nil
		packet.FileFacts = &facts
	}
	if packet.DNSData != nil {
		metadata := *packet.DNSData
		metadata.Answers = append([]types.DNSAnswer(nil), metadata.Answers...)
		packet.DNSData = &metadata
	}
	if packet.HTTPData != nil {
		metadata := *packet.HTTPData
		metadata.Headers = cloneStringMap(metadata.Headers)
		packet.HTTPData = &metadata
	}
	if packet.EmailData != nil {
		metadata := *packet.EmailData
		metadata.RcptTo = append([]string(nil), metadata.RcptTo...)
		metadata.IMAPFlags = append([]string(nil), metadata.IMAPFlags...)
		packet.EmailData = &metadata
	}
	if packet.VoIPData != nil {
		metadata := *packet.VoIPData
		metadata.Headers = cloneStringMap(metadata.Headers)
		metadata.RawSIP = append([]byte(nil), metadata.RawSIP...)
		metadata.SMS = sms.Clone(metadata.SMS)
		if metadata.AccessNetworkInfo != nil {
			ani := *metadata.AccessNetworkInfo
			ani.Parameters = cloneStringMap(ani.Parameters)
			metadata.AccessNetworkInfo = &ani
		}
		packet.VoIPData = &metadata
	}
	return packet
}

func cloneStringMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}
