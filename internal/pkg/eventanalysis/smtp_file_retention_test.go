package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/fileanalysis"
	"github.com/stretchr/testify/require"
)

func smtpFileEnvelope(t *testing.T, r *Runtime) events.Envelope {
	t.Helper()
	env, err := r.envelope(Source{NodeID: "node"}, &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 40000, DstPort: 25, Transport: "tcp"}, time.Unix(1, 0), events.CaptureScopeFull, false)
	require.NoError(t, err)
	return env
}

func TestSMTPFileRetentionRefusalKeepsValidSMTPEventAndSeparateCounters(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	r.cfg.IncludeEmailBodyPreview = true
	r.reassemblyRetention.stats.Limit = 0
	env := smtpFileEnvelope(t, r)
	before := r.Stats()
	r.emitCompletedMetadata(env, &data.PacketMetadata{Email: &data.EmailMetadata{MailFrom: "a@b", ContentType: "multipart/mixed; boundary=x", BodyPreview: "--x\r\nContent-Disposition: attachment; filename=a\r\n\r\nhello\r\n--x--\r\n"}}, nil, nil, false)
	require.Equal(t, before.Invalid, r.Stats().Invalid)
	require.Equal(t, before.Dropped, r.Stats().Dropped)
	require.Positive(t, r.ReassemblyRetentionStats().DecodeRejected)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 1)
	require.Equal(t, events.KindSMTP, sink.events[0].Kind())
}

func TestSMTPFileRetentionLateMalformedPartKeepsPreviousNoFilesBehavior(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	r.cfg.IncludeEmailBodyPreview = true
	body := "--x\r\nContent-Disposition: attachment; filename=a\r\n\r\nhello\r\n--x\r\ninvalid\r\n\r\nbody\r\n--x--\r\n"
	before := r.Stats()
	r.emitCompletedMetadata(smtpFileEnvelope(t, r), &data.PacketMetadata{Email: &data.EmailMetadata{ContentType: "multipart/mixed; boundary=x", BodyPreview: body}}, nil, nil, false)
	require.Equal(t, before.Invalid+1, r.Stats().Invalid)
	require.Zero(t, r.ReassemblyRetentionStats().Rejected)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 1)
	require.Equal(t, events.KindSMTP, sink.events[0].Kind())
}

func TestSMTPFileRetentionVisitorHashesAndTruncatesEachPart(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	r.cfg.IncludeEmailBodyPreview = true
	r.cfg.Files.MaxFileSize = 3
	var err error
	r.files, err = fileanalysis.New(fileanalysis.Config{MaxFileSize: 3})
	require.NoError(t, err)
	body := "--x\r\nContent-Disposition: attachment; filename=a\r\n\r\nhello\r\n--x\r\nContent-Disposition: attachment; filename=b\r\n\r\nabc\r\n--x--\r\n"
	r.emitSMTPFiles(smtpFileEnvelope(t, r), &data.EmailMetadata{ContentType: "MULTIPART/mixed; boundary=x", BodyPreview: body})
	require.Zero(t, r.Stats().Invalid)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Positive(t, r.ReassemblyRetentionStats().Peak)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 2)
	first := sink.events[0].(events.FileMetadataEvent)
	second := sink.events[1].(events.FileMetadataEvent)
	require.Equal(t, "a", first.Filename)
	require.EqualValues(t, 3, first.SeenBytes)
	require.True(t, first.TimedOut)
	require.False(t, first.HashComplete)
	require.Equal(t, "b", second.Filename)
	require.Equal(t, "900150983cd24fb0d6963f7d28e17f72", second.MD5)
	require.True(t, second.HashComplete)
}
