package ssh

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestStreamRetainedLiveFramePositions(t *testing.T) {
	var s Stream
	type span struct {
		seq  uint32
		data string
	}
	retained := func() []span {
		var spans []span
		s.ForEachRetained(func(seq uint32, data []byte) { spans = append(spans, span{seq, string(data)}) })
		return spans
	}
	require.NoError(t, s.FeedAt([]byte("SS"), 0xffffffff, nil))
	require.Equal(t, []span{{0xffffffff, "SS"}}, retained())
	require.NoError(t, s.FeedAt([]byte("H-2.0-test\r\n"), 1, nil))
	require.Empty(t, retained(), "emitted identification is not retained raw history")
	packet := testPacket(testKEXPayload(asymmetricLists()))
	const packetSeq uint32 = 100
	require.NoError(t, s.FeedAt(packet[:3], packetSeq, nil))
	require.Equal(t, []span{{packetSeq, string(packet[:3])}}, retained())
	require.NoError(t, s.FeedAt(packet[3:9], packetSeq+3, nil))
	require.Equal(t, 9, s.BufferedBytes())
	require.Equal(t, []span{{packetSeq, string(packet[:9])}}, retained(), "copied header must not be visited twice; allocated unfilled packet bytes are not input")
	require.NoError(t, s.FeedAt(packet[9:], packetSeq+9, nil))
	require.Empty(t, retained(), "completed packet ownership ends on observation")
}

func TestStreamRetainedReleasedOnTerminalAndUnknownPositions(t *testing.T) {
	for _, terminal := range []string{"stop", "end", "unknown"} {
		t.Run(terminal, func(t *testing.T) {
			var s Stream
			require.NoError(t, s.FeedAt([]byte("SSH-"), 12, nil))
			switch terminal {
			case "stop":
				s.Stop(StopGap)
			case "end":
				s.End()
			case "unknown":
				require.NoError(t, s.Feed([]byte("2"), nil))
			}
			s.ForEachRetained(func(uint32, []byte) { t.Fatal("no positionable live bytes should remain") })
		})
	}
}

func TestStreamIdentificationPosition(t *testing.T) {
	for _, terminator := range []string{"\n", "\r\n"} {
		t.Run(map[string]string{"\n": "LF", "\r\n": "CRLF"}[terminator], func(t *testing.T) {
			var stream Stream
			var observed Observation
			require.NoError(t, stream.FeedAt([]byte("SS"), 0xffffffff, nil))
			require.NoError(t, stream.FeedAt([]byte("H-2.0-position"+terminator), 1, func(o Observation) { observed = o }))
			require.Equal(t, "SSH-2.0-position", observed.Identification.Banner)
			require.Equal(t, IdentificationPosition{Sequence: 0xffffffff, Known: true, CRLF: terminator == "\r\n"}, observed.IdentificationPosition)
			require.Zero(t, stream.BufferedBytes(), "line ownership moved to observation")
		})
	}
}
