//go:build all

package hunter

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	hunterfilter "github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/stretchr/testify/require"
)

type publicationCaptureOwner struct {
	before, after error
	publications  int
}

func (*publicationCaptureOwner) Restart([]*management.Filter) error {
	return errors.New("legacy restart must not be used")
}
func (*publicationCaptureOwner) ApplyInitialFilters([]*management.Filter) error { return nil }
func (c *publicationCaptureOwner) PublishCapturePolicy(_ []*management.Filter, publish func() error) error {
	if c.before != nil {
		return c.before
	}
	if err := publish(); err != nil {
		return err
	}
	c.publications++
	return c.after
}

type publicationDisconnect struct{}

func (publicationDisconnect) MarkDisconnected() {}

func TestManagerPublicationFailureNeverRecreatesRealApplicationLifetimes(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "rejected_before_publication", true: "published_capture_inactive"}[committed], func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			capture := &publicationCaptureOwner{}
			manager := hunterfilter.New("edge", capture, publicationDisconnect{})
			manager.SetApplicationFilterUpdater(af)
			bpf := &management.Filter{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}
			old := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
			next := []*management.Filter{bpf, {Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "0.0.0.0/0", Enabled: true}}
			require.NoError(t, manager.SetInitialFilters(old))
			packet := offlineRawPacket(t, 1).Packet
			selected, _, oldProof := af.MatchPacketWithSelectionProof(packet)
			require.True(t, selected)
			cause := errors.New("injected source installation failure")
			if committed {
				capture.after = cause
			} else {
				capture.before = cause
			}
			err = manager.SetInitialFilters(next)
			require.ErrorIs(t, err, cause)
			require.Equal(t, committed, sharedfilter.IsPolicyPublished(err))
			selected, _ = af.CurrentSelection(oldProof)
			require.Equal(t, !committed, selected, "rejection preserves old proof; publication revokes it without fake rollback")
			if committed {
				require.Equal(t, next, manager.GetFilters())
				require.False(t, manager.CaptureAllowed(time.Now()))
			} else {
				require.Equal(t, old, manager.GetFilters())
			}
			selected, _, currentProof := af.MatchPacketWithSelectionProof(packet)
			require.True(t, selected)
			capture.before, capture.after = nil, nil
			require.NoError(t, manager.SetInitialFilters(next))
			require.True(t, manager.CaptureAllowed(time.Now()))
			selected, _ = af.CurrentSelection(oldProof)
			require.False(t, selected, "no retry can revive the old selecting lifetime")
			if committed {
				selected, _ = af.CurrentSelection(currentProof)
				require.True(t, selected, "capture recovery preserves the already published application generation")
			}
		})
	}
}
