package source

import (
	"bytes"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type multipartSelectionFilter struct {
	queuedSelectionFilter
	publication uint64
	afterFirst  func()
}

func (f *multipartSelectionFilter) FragmentPolicyGeneration() uint64 { return f.publication }
func (f *multipartSelectionFilter) MatchPacketWithSelectionProof(p gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	for id, token := range f.active {
		if bytes.Contains(p.TransportLayer().LayerPayload(), []byte("Call-ID: "+id+"\r\n")) {
			return true, []string{id}, capturepolicy.FilterSelectionProof{id: token}
		}
	}
	return false, nil, nil
}
func (f *multipartSelectionFilter) MatchPacketWithIDs(p gopacket.Packet) (bool, []string) {
	ok, ids, _ := f.MatchPacketWithSelectionProof(p)
	return ok, ids
}
func (f *multipartSelectionFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	ok, ids := f.queuedSelectionFilter.CurrentSelection(proof)
	if id, ok := proof["standalone"]; ok && f.active["standalone"] == id {
		return true, []string{"standalone"}
	}
	if _, first := proof["first"]; first && f.afterFirst != nil {
		apply := f.afterFirst
		f.afterFirst = nil
		apply()
	}
	return ok, ids
}

func TestNativeMultipartSMSRechecksAllContributorsAtOutput(t *testing.T) {
	for _, scenario := range []string{"unchanged", "withdrawn", "withdrawn after first", "deadline", "conflict", "mixed publication", "clean drain"} {
		t.Run(scenario, func(t *testing.T) {
			s := queuedSelectionSource(t)
			s.config.BatchSize = 1 // Each contributing packet has a distinct consumer owner.
			now := time.Unix(1600, 0)
			require.NoError(t, s.SetObservationClock(observationclock.NewLive(func() time.Time { return now })))
			owner := sipretention.New(8<<20, 8<<20)
			require.NoError(t, s.SetSIPRetention(owner))
			require.NoError(t, s.SetSMSConfig(smsflow.Config{Keywords: []string{"hello"}, Assembly: sms.Config{Lifetime: time.Minute}}))
			active := capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}, "standalone": {3}}
			filter := &multipartSelectionFilter{queuedSelectionFilter: queuedSelectionFilter{direct: true, active: active}, publication: 1}
			s.SetApplicationFilter(filter)
			send := func(id, text string, part uint8) []byte {
				packet := smsSourcePacket(t, id, text, part)
				s.processCapturedPacket(smsSourceInfo(packet), nil)
				return packet.Data
			}
			firstRaw := send("first", "hel", 1)
			secondRaw := send("second", "lo", 2)
			first, second := <-s.Batches(), <-s.Batches()
			standaloneRaw := send("standalone", "hello", 0)
			standalone := <-s.Batches()
			t.Cleanup(standalone.RunAfterProcess)
			t.Cleanup(first.RunAfterProcess)
			t.Cleanup(second.RunAfterProcess)
			switch scenario {
			case "withdrawn":
				delete(active, "first")
				filter.publication++
			case "mixed publication":
				delete(active, "second")
				filter.publication++
				filter.afterFirst = func() { delete(active, "first"); active["second"] = [32]byte{2}; filter.publication++ }
			case "deadline":
				now = now.Add(time.Minute)
			case "conflict":
				send("first", "different", 1)
			case "clean drain":
				s.retireSMS(true)
			}
			first.RunBeforeProcess()
			survives := scenario == "unchanged" || scenario == "clean drain"
			if survives || scenario == "withdrawn after first" {
				wire, err := first.ToProtoBatchE()
				require.NoError(t, err)
				require.Len(t, wire.Packets, 1)
				require.Equal(t, firstRaw, wire.Packets[0].Data)
				require.Equal(t, "hello", wire.Packets[0].GetMetadata().GetSip().GetSms().GetAssembly().GetText())
			} else {
				require.Empty(t, first.Envelopes)
			}
			first.RunAfterProcess()
			if scenario == "withdrawn after first" {
				delete(active, "first")
				filter.publication++
			}
			if scenario == "withdrawn" || scenario == "mixed publication" {
				// Reinstalling a previously observed value cannot revive a rejected group.
				active["first"] = [32]byte{1}
				active["second"] = [32]byte{2}
				filter.publication++
			}
			second.RunBeforeProcess()
			if survives {
				wire, err := second.ToProtoBatchE()
				require.NoError(t, err)
				require.Len(t, wire.Packets, 1)
				require.Equal(t, secondRaw, wire.Packets[0].Data)
				require.Equal(t, "hello", wire.Packets[0].GetMetadata().GetSip().GetSms().GetAssembly().GetText())
			} else {
				require.Empty(t, second.Envelopes)
			}
			second.RunAfterProcess()
			standalone.RunBeforeProcess()
			wire, err := standalone.ToProtoBatchE()
			require.NoError(t, err)
			require.Len(t, wire.Packets, 1)
			require.Equal(t, standaloneRaw, wire.Packets[0].Data)
			standalone.RunAfterProcess()
			s.closeSMS()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestNativeMultipartSMSUnfilteredContributorCannotAcquireNewSelection(t *testing.T) {
	s := queuedSelectionSource(t)
	owner := sipretention.New(8<<20, 8<<20)
	require.NoError(t, s.SetSIPRetention(owner))
	for _, item := range []struct {
		id, text string
		part     uint8
	}{{"first", "hel", 1}, {"second", "lo", 2}} {
		s.processCapturedPacket(smsSourceInfo(smsSourcePacket(t, item.id, item.text, item.part)), nil)
	}
	batch := smsBatch(t, s)
	t.Cleanup(batch.RunAfterProcess)
	require.Len(t, batch.Envelopes, 2)
	s.SetApplicationFilter(&queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"second": {2}}})
	batch.RunBeforeProcess()
	require.Empty(t, batch.Envelopes)
	batch.RunAfterProcess()
	s.closeSMS()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
