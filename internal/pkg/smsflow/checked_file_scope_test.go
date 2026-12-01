package smsflow

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
)

func checkedFileSMS(t *testing.T, r pipeline.SIPResult, layers ...observationscope.Layer) pipeline.SIPResult {
	t.Helper()
	r = fileSMS(t, r, smsFileFacts())
	path, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: layers})
	require.NoError(t, err)
	r.Packet.Source.NativeEncapsulationScope = path
	return r
}

func TestCheckedFileSMSMultipartUsesOnlyItsPath(t *testing.T) {
	firstVLAN, err := observationscope.NewVLANLayer(0x8100, 10)
	require.NoError(t, err)
	secondVLAN, err := observationscope.NewVLANLayer(0x8100, 20)
	require.NoError(t, err)
	source, destination := netip.MustParseAddrPort("192.0.2.1:19000"), netip.MustParseAddrPort("192.0.2.2:4789")
	firstVXLAN, err := observationscope.NewVXLANLayer(source, destination, 10)
	require.NoError(t, err)
	secondVXLAN, err := observationscope.NewVXLANLayer(source, destination, 20)
	require.NoError(t, err)
	for _, path := range []struct {
		name        string
		first, next observationscope.Layer
	}{
		{"VLAN", firstVLAN, secondVLAN},
		{"VXLAN", firstVXLAN, secondVXLAN},
	} {
		t.Run(path.name, func(t *testing.T) {
			config := Config{Keywords: []string{"hello"}, CheckedFileIsolation: true}
			allowance := sipretention.New(1<<20, 1<<20)
			c := boundController(t, config, allowance)
			rec := &recorder{}
			firstA := checkedFileSMS(t, request("part-one", 1, partMessage(1, "hel")), path.first)
			lastB := checkedFileSMS(t, request("part-two", 2, partMessage(2, "lo")), path.next)
			lastA := checkedFileSMS(t, request("part-two", 2, partMessage(2, "lo")), path.first)
			firstB := checkedFileSMS(t, request("part-one", 1, partMessage(1, "hel")), path.next)
			require.Equal(t, Scope(firstA), Scope(lastB))
			process(t, c, rec.entry("first A", firstA))
			process(t, c, rec.entry("last B", lastB))
			expectLabels(t, rec)
			process(t, c, rec.entry("last A", lastA))
			expectLabels(t, rec, "first A", "last A")
			process(t, c, rec.entry("first B", firstB))
			expectLabels(t, rec, "first A", "last A", "last B", "first B")
			idA := rec.delivered[0].result.SMS.Assembly.ID
			idB := rec.delivered[2].result.SMS.Assembly.ID
			require.NotEqual(t, idA, idB)
			for i, got := range rec.delivered {
				assembly := got.result.SMS.Assembly
				require.Equal(t, sms.AssemblyComplete, assembly.Status)
				require.Equal(t, "hello", assembly.Text)
				require.True(t, strings.HasPrefix(assembly.ID, sms.GroupKey(Scope(firstA), firstA.SMS)+":"))
				require.Equal(t, []string{idA, idB}[i/2], assembly.ID)
			}
			legacy := newController(t, Config{Keywords: config.Keywords})
			legacyRecords := &recorder{}
			process(t, legacy, legacyRecords.entry("first A", firstA))
			process(t, legacy, legacyRecords.entry("last A", lastA))
			require.Equal(t, idA, legacyRecords.delivered[0].result.SMS.Assembly.ID)
			c.Close()
			require.Zero(t, allowance.Snapshot().PayloadBytes)
			require.Zero(t, allowance.Snapshot().MetadataBytes)
		})
	}
}

func TestCheckedFileSMSWithoutKeywordPredicateKeepsPathLocalProgress(t *testing.T) {
	vlan, err := observationscope.NewVLANLayer(0x8100, 10)
	require.NoError(t, err)
	c := newController(t, Config{CheckedFileIsolation: true})
	rec := &recorder{}
	first := checkedFileSMS(t, request("first", 1, partMessage(1, "hel")), vlan)
	unknown := fileSMS(t, request("last", 2, partMessage(2, "lo")), smsFileFacts())
	last := checkedFileSMS(t, request("last", 2, partMessage(2, "lo")), vlan)
	process(t, c, rec.entry("first checked", first))
	process(t, c, rec.entry("last unknown", unknown))
	process(t, c, rec.entry("last checked", last))
	expectLabels(t, rec, "first checked", "last unknown", "last checked")
	require.Equal(t, sms.AssemblyPending, rec.delivered[0].result.SMS.Assembly.Status)
	require.Equal(t, sms.AssemblyPending, rec.delivered[1].result.SMS.Assembly.Status)
	require.Equal(t, sms.AssemblyComplete, rec.delivered[2].result.SMS.Assembly.Status)
	require.Equal(t, "hello", rec.delivered[2].result.SMS.Assembly.Text)
	require.Equal(t, rec.delivered[0].result.SMS.Assembly.ID, rec.delivered[2].result.SMS.Assembly.ID)
	require.NotEqual(t, rec.delivered[0].result.SMS.Assembly.ID, rec.delivered[1].result.SMS.Assembly.ID)
}

func TestCheckedFileSMSResponsesAndControlsStayOnTheirPath(t *testing.T) {
	vlanA, err := observationscope.NewVLANLayer(0x8100, 10)
	require.NoError(t, err)
	vlanB, err := observationscope.NewVLANLayer(0x8100, 20)
	require.NoError(t, err)
	c := newController(t, Config{Keywords: []string{"hello"}, CheckedFileIsolation: true})
	rec := &recorder{}
	first := checkedFileSMS(t, request("same-transaction", 1, textMessage("hello")), vlanA)
	other := checkedFileSMS(t, request("same-transaction", 1, textMessage("hello")), vlanB)
	require.Equal(t, transaction(Scope(first), first), transaction(Scope(other), other))
	process(t, c, rec.entry("request A", first))
	process(t, c, rec.entry("response B", response(other, 200)))
	process(t, c, rec.entry("RP ACK B", checkedFileSMS(t, control("same-control", first.SMS.Reference), vlanB)))
	expectLabels(t, rec, "request A")
	process(t, c, rec.entry("response A", response(first, 200)))
	process(t, c, rec.entry("RP ACK A", checkedFileSMS(t, control("same-control", first.SMS.Reference), vlanA)))
	expectLabels(t, rec, "request A", "response A", "RP ACK A")
	process(t, c, rec.entry("request B", other))
	expectLabels(t, rec, "request A", "response A", "RP ACK A", "response B", "RP ACK B", "request B")
}
