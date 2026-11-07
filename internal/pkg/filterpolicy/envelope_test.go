package filterpolicy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPolicyEnvelopeBoundsApplyToProducerAndVerifier(t *testing.T) {
	cfg, signer := policyfixture.Config(t)
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	filters := make([]*management.Filter, 10000)
	for i := range filters {
		filters[i] = &management.Filter{Id: fmt.Sprintf("%s%05d", cfg.Namespace(), i), Type: management.FilterType_FILTER_SIP_URI, Pattern: "alice@example.test", Enabled: true}
	}
	signed, err := verifier.Sign(signer, 1, filters)
	require.NoError(t, err, "the filter count limit is inclusive")
	require.NoError(t, verifier.Verify(signed))
	filters = append(filters, &management.Filter{Id: cfg.Namespace() + "extra", Type: management.FilterType_FILTER_SIP_URI, Pattern: "alice@example.test"})
	_, err = verifier.Sign(signer, 2, filters)
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
	oversized := proto.Clone(signed).(*management.SignedPolicySnapshot)
	oversized.Snapshot.Filters = append(oversized.Snapshot.Filters, filters[len(filters)-1])
	require.ErrorIs(t, verifier.Verify(oversized), filterpolicy.ErrInvalid)

	input := &management.PolicySnapshot{ProtocolVersion: 1, Domain: cfg.Domain, AuthorityId: cfg.AuthorityID, Revision: 1, Filters: []*management.Filter{{Id: cfg.Namespace() + "large", Type: management.FilterType_FILTER_SIP_URI, Pattern: strings.Repeat("x", filterpolicy.MaxSnapshotBytes)}}}
	_, err = verifier.SignSnapshot(signer, input)
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
	require.Len(t, input.Filters, 1, "rejected producer input remains caller-owned")
	require.Len(t, input.Filters[0].Pattern, filterpolicy.MaxSnapshotBytes)
}

func TestPolicyTypedProducerHonorsTraversedFieldBudget(t *testing.T) {
	cfg, signer := policyfixture.Config(t)
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	input := grantSnapshot()
	// The byte and filter budgets alone do not bound collection traversal.
	// These bounded, distinct source IDs otherwise satisfy selection semantics.
	input.SourceIds = make([]string, 100001)
	input.SourceIds[0] = "hunter"
	for i := 1; i < len(input.SourceIds); i++ {
		input.SourceIds[i] = fmt.Sprintf("hunter%06d", i)
	}
	_, err = verifier.SignSnapshot(signer, input)
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
	require.Len(t, input.SourceIds, 100001)
	_, err = verifier.SignSnapshot(nil, grantSnapshot())
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
}
