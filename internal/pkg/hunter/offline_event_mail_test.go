//go:build all

package hunter

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

// The real event consumer must finalize native TCP before sealing the event
// producer. A complete SMTP transaction can emerge at EOF; an unterminated DATA
// body cannot acquire completion authority merely because the input stopped.
func TestFiniteHunterEventMailFinalizationPreservesCapturedTimeAndIncompleteState(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		for _, complete := range []bool{false, true} {
			for _, corrupt := range []bool{false, true} {
				name := profile + map[bool]string{false: "/incomplete", true: "/complete"}[complete] + map[bool]string{false: "/EOF", true: "/corrupt"}[corrupt]
				t.Run(name, func(t *testing.T) {
					originals := finiteSMTPOriginals(t, complete)
					f := newFiniteEventFixture(t, profile, originals, corrupt, false, false)
					ctx, _, done := runFiniteHunter(t, f.h)
					err := finiteHunterResult(t, done)
					if corrupt {
						require.ErrorIs(t, err, io.ErrUnexpectedEOF)
						require.NotErrorIs(t, err, context.Canceled)
					} else {
						require.NoError(t, err)
					}
					require.NoError(t, ctx.Err())
					require.True(t, f.h.finiteCaptureCompleted.Load())
					high, known := f.h.captureManager.FinalObservationTime()
					require.True(t, known)
					require.True(t, high.Equal(originals[len(originals)-1].Packet.Metadata().Timestamp))
					messages, files := 0, 0
					deadline := time.NewTimer(5 * time.Second)
					defer deadline.Stop()
					for {
						select {
						case event := <-f.receiver.sink.received:
							require.False(t, event.Envelope().Timestamp.After(high), "EOF and invalid future record headers cannot supply an analysis timestamp")
							switch value := event.(type) {
							case events.SMTPEvent:
								if value.Subject != "" {
									messages++
									require.Equal(t, "selected-a", value.Subject)
								}
							case events.FileMetadataEvent:
								files++
							case events.ConnEvent:
								if complete {
									require.Positive(t, messages, "EOF must join completed SMTP publication before event custody settles")
								} else {
									require.Zero(t, messages, "incomplete DATA cannot become a completed message at EOF")
									require.Zero(t, files, "incomplete DATA cannot become a completed file at EOF")
								}
								state := f.h.eventSpool.CompletionSnapshot()
								require.Zero(t, state.Status.PendingRecords)
								require.Zero(t, state.Status.PendingLosses)
								require.Equal(t, state.LastBatchSequence, state.RetiredBatchSequence)
								return
							}
						case <-deadline.C:
							t.Fatal("actual event processor did not publish joined connection finalization")
						}
					}
				})
			}
		}
	}
}
