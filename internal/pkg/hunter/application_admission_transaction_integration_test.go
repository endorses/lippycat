//go:build all

package hunter

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

var errApplicationAdmissionWrite = errors.New("injected application admission write")

type applicationAdmissionBackend struct {
	prefixes []netip.Prefix
	allowAll bool
	failures int
}

func (*applicationAdmissionBackend) PutEndpoint(ctx context.Context, _ mediaadmission.EndpointKey) error {
	return ctx.Err()
}
func (*applicationAdmissionBackend) DeleteEndpoint(ctx context.Context, _ mediaadmission.EndpointKey) error {
	return ctx.Err()
}
func (*applicationAdmissionBackend) ListEndpoints(ctx context.Context, _ mediaadmission.DomainID) ([]mediaadmission.EndpointKey, error) {
	return nil, ctx.Err()
}
func (*applicationAdmissionBackend) SetControl(ctx context.Context, _ mediaadmission.DomainID, _ mediaadmission.Control) error {
	return ctx.Err()
}
func (b *applicationAdmissionBackend) ReplaceSelectors(ctx context.Context, _ mediaadmission.DomainID, prefixes []netip.Prefix, allowAll bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.prefixes = append([]netip.Prefix(nil), prefixes...)
	b.allowAll = allowAll
	if b.failures > 0 {
		b.failures--
		return errApplicationAdmissionWrite
	}
	return nil
}

func TestRealAdmissionParticipantRejectsWithoutRevokingApplicationProof(t *testing.T) {
	for _, failures := range []int{1, 2} {
		t.Run(map[int]string{1: "restored", 2: "rollback_requires_reconciliation"}[failures], func(t *testing.T) {
			config := mediaadmission.DefaultConfig()
			config.Enabled = true
			backend := &applicationAdmissionBackend{}
			controller, err := mediaadmission.NewController(t.Context(), config, backend)
			require.NoError(t, err)
			session := &admissionintegration.Session{Config: config, Controller: controller}
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.SetAdmissionPolicyPreparer(func(prefixes []netip.Prefix, unfiltered bool) (sharedfilter.PreparedApplicationPolicy, error) {
				return session.PrepareSelectors(t.Context(), prefixes, unfiltered)
			}))
			old := []*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
			require.NoError(t, af.UpdateFiltersChecked(old))
			packet := offlineRawPacket(t, 1).Packet
			selected, ids, proof := af.MatchPacketWithSelectionProof(packet)
			require.True(t, selected)
			require.Equal(t, []string{"ip"}, ids)
			before := append([]netip.Prefix(nil), backend.prefixes...)
			next := []*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "198.51.100.1", Enabled: true}}
			prepared, err := af.PrepareFiltersStateChecked(next, true)
			require.NoError(t, err)
			require.Equal(t, before, backend.prefixes)
			require.NoError(t, prepared.Close())
			selected, ids = af.CurrentSelection(proof)
			require.True(t, selected)
			require.Equal(t, []string{"ip"}, ids)

			backend.failures = failures
			err = af.UpdateFiltersChecked(next)
			require.ErrorIs(t, err, errApplicationAdmissionWrite)
			if failures > 1 {
				require.ErrorContains(t, err, "restore admission selectors")
			}
			selected, ids = af.CurrentSelection(proof)
			require.True(t, selected, "failed participant publication cannot recreate the old predicate lifetime")
			require.Equal(t, []string{"ip"}, ids)
			require.True(t, af.MatchPacket(packet))
			require.NoError(t, controller.Reconcile(t.Context(), 0))
			require.Equal(t, before, backend.prefixes, "retry must retain old desired selectors")
			require.False(t, backend.allowAll)
			require.NoError(t, af.UpdateFiltersChecked(next))
			selected, ids = af.CurrentSelection(proof)
			require.False(t, selected, "successful predicate replacement must revoke old evidence")
			require.Empty(t, ids)
		})
	}
}
