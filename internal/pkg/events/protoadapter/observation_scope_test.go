package protoadapter

import (
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLocalObservationScopeSurvivesProjectionWithoutChangingFormats(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "capture", ObservationDomainKnown: true})
	require.NoError(t, err)
	env := testEnvelope(1)
	env.EventID, env.ProducerSessionID, env.EventSequence = "", "", 0
	env.Provenance.ObservationScope = scope
	ev := events.NewDNSEvent(env)
	ev.Query = "example.test"
	cloned := events.NewKnownHostEvent(env).Clone()
	require.Equal(t, scope, cloned.Envelope().Provenance.ObservationScope)
	producer, err := events.NewLiveProducer("node")
	require.NoError(t, err)
	projected := producer.Assign(ev).(events.DNSEvent)
	require.Equal(t, scope, projected.Envelope().Provenance.ObservationScope)
	withScope, err := ToProto(projected)
	require.NoError(t, err)
	jsonWithScope, err := json.Marshal(projected)
	require.NoError(t, err)
	projected.EventEnvelope.Provenance.ObservationScope = observationscope.Scope{}
	withoutScope, err := ToProto(projected)
	require.NoError(t, err)
	require.True(t, proto.Equal(withScope, withoutScope))
	jsonWithoutScope, err := json.Marshal(projected)
	require.NoError(t, err)
	require.Equal(t, jsonWithoutScope, jsonWithScope)
	decoded, omission, err := FromProto(withScope)
	require.NoError(t, err)
	require.Nil(t, omission)
	require.False(t, decoded.Envelope().Provenance.ObservationScope.Available())
}
