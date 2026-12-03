//go:build all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func radiusEventLocalUser(t *testing.T, user string) radius.ObservationMatcher {
	t.Helper()
	cmd := &cobra.Command{}
	radiusconfig.RegisterFlags(cmd)
	require.NoError(t, cmd.Flags().Set("radius-username", user))
	require.NoError(t, cmd.Flags().Set("radius-operator-scope", "operator"))
	require.NoError(t, cmd.Flags().Set("radius-profile-revision", "v1"))
	settings, err := radiusconfig.Resolve(cmd, viper.New())
	require.NoError(t, err)
	return settings.Matcher
}

func (f *radiusLifetimeFixture) eventInput(t *testing.T, index int, at time.Time) capture.PacketInfo {
	t.Helper()
	return eventFixtureInActiveCapture(t, f.hunter, radiusLifetimePacket(t, f.packets[index], at, nil))
}

func TestRADIUSEventSelectionNeedsCompleteGroupWhenLocalCriteriaExist(t *testing.T) {
	for _, tc := range []struct {
		name, local, managed string
		empty                NoFilterPolicy
		selected, attributed bool
	}{
		{"local request and response", "alice@example.test", "", NoFilterPolicyDeny, true, true},
		{"independent complete managed group", "other@example.test", "radius", NoFilterPolicyDeny, true, true},
		{"generic IP cannot satisfy local criteria", "other@example.test", "ip", NoFilterPolicyAllow, false, false},
		{"empty allow cannot satisfy local criteria", "other@example.test", "", NoFilterPolicyAllow, false, false},
		{"independent IP without local criteria", "", "ip", NoFilterPolicyDeny, true, false},
		{"empty allow without local criteria", "", "", NoFilterPolicyAllow, true, false},
		{"empty deny without local criteria", "", "", NoFilterPolicyDeny, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
			h := f.hunter
			if tc.local != "" {
				h.config.RADIUSMatcher = radiusEventLocalUser(t, tc.local)
			}
			var rules []*management.Filter
			switch tc.managed {
			case "radius":
				rules = h.filterManager.GetFilters()
			case "ip":
				rules = []*management.Filter{{Id: "endpoint", Enabled: true, Revision: 1, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: f.packets[0].Packet.NetworkLayer().NetworkFlow().Src().String()}}
			}
			h.applicationFilter.SetNoFilterPolicy(tc.empty)
			require.NoError(t, h.applicationFilter.UpdateFiltersChecked(rules))
			at := time.Now()
			request := f.eventInput(t, 0, at)
			require.Equal(t, tc.selected, h.selectRADIUSEvent(&request))
			require.NotNil(t, request.RADIUS)
			require.Equal(t, tc.attributed, len(request.RADIUS.Direct) > 0)

			response := f.eventInput(t, 1, at.Add(time.Millisecond))
			require.Equal(t, tc.selected, h.selectRADIUSEvent(&response))
			require.NotNil(t, response.RADIUS)
			require.Equal(t, radius.AssociationUnique, response.RADIUS.Association.Status)
			require.Equal(t, request.RADIUS.Association.RequestInstanceID, response.RADIUS.Association.RequestInstanceID)
			require.Empty(t, response.RADIUS.Direct)
			require.Equal(t, tc.attributed, len(response.RADIUS.Inherited) > 0)
			validation, stats := h.radiusProcessor.Stats()
			require.EqualValues(t, 2, validation.Valid)
			require.EqualValues(t, 1, stats.Requests, "unselected requests must also compete for association")
		})
	}
}

func TestRADIUSEventRetiresCaptureEvidenceOnSourceReopen(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	h := f.hunter
	h.config.RADIUSOnly = true
	at := time.Now()
	request := f.eventInput(t, 0, at)
	require.True(t, h.selectRADIUSEvent(&request))
	response := f.eventInput(t, 1, at.Add(time.Millisecond))
	require.True(t, h.selectRADIUSEvent(&response))
	require.Equal(t, radius.AssociationUnique, response.RADIUS.Association.Status)

	require.NoError(t, h.captureManager.Restart(h.filterManager.GetFilters()))
	h.analyzeEventPacket(request)
	validation, _ := h.radiusProcessor.Stats()
	require.EqualValues(t, 2, validation.Valid, "a dequeued retired epoch cannot update the native observer")

	boundary := h.captureManager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	next := f.eventInput(t, 1, boundary.Add(time.Millisecond))
	require.False(t, h.selectRADIUSEvent(&next))
	require.NotNil(t, next.RADIUS)
	require.Equal(t, radius.AssociationMissing, next.RADIUS.Association.Status)
	require.Empty(t, next.RADIUS.Inherited)
	require.NotEqual(t, request.RADIUS.Scope.Epoch, next.RADIUS.Scope.Epoch)
}

func TestRADIUSEventInheritedManagedReferenceMustRemainCurrent(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	h := f.hunter
	h.config.RADIUSMatcher = radiusEventLocalUser(t, "other@example.test")
	at := time.Now()
	request := f.eventInput(t, 0, at)
	require.True(t, h.selectRADIUSEvent(&request))
	require.NotEmpty(t, request.RADIUS.Direct)
	require.NoError(t, h.applicationFilter.UpdateFiltersChecked([]*management.Filter{{Id: "user", Enabled: true, Revision: 2, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"}}))
	response := f.eventInput(t, 1, at.Add(time.Millisecond))
	require.False(t, h.selectRADIUSEvent(&response))
	require.NotNil(t, response.RADIUS)
	require.Equal(t, radius.AssociationUnique, response.RADIUS.Association.Status)
	require.Empty(t, response.RADIUS.Inherited)
}

func TestRADIUSEventBlockedDestinationCannotSeedNativeAssociation(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	h := f.hunter
	h.config.RADIUSOnly = true
	spool, _, _, _ := destinationProductionFixture(t, 0)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, h.initializeEventDestinationAccess(spool))
	h.analyzeEventPacket(f.eventInput(t, 0, time.Now()))
	require.EqualValues(t, 1, h.statsCollector.GetCaptureQueueRetiredPacketProducts())
	validation, stats := h.radiusProcessor.Stats()
	require.Zero(t, validation.Valid)
	require.Zero(t, stats.Requests)
}
