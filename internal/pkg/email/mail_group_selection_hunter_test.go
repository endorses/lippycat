//go:build hunter || all

package email

import (
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type mailGroupedTestProvider struct {
	selectionTestProvider
	calls     int
	remaining int
	owners    []MailOwnerSelection
}

func (p *mailGroupedTestProvider) SelectMailOriginalOwners(_ MailSelectionSnapshot, owners []MailOwnerSelection, limit int) (MailSelectedContribution, error) {
	p.calls++
	p.remaining = limit
	p.owners = append([]MailOwnerSelection(nil), owners...)
	return MailSelectedContribution{Bytes: 1, Forward: func(capture.PacketInfo, *data.PacketMetadata, func() bool) error { return nil }}, nil
}

func TestMailGroupedLocalSelectionRequiresEveryOwnerAndLifetime(t *testing.T) {
	for _, mode := range []string{"all match", "one nonmatch", "missing metadata", "foreign lifetime", "retired lifetime", "zero owners", "no positive filter"} {
		t.Run(mode, func(t *testing.T) {
			provider := &mailGroupedTestProvider{}
			filter := NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
			if mode == "no positive filter" {
				filter = nil
			}
			token := &mailLocalFilterLifetime{}
			remote := &selectionTestSnapshot{lifetime: "remote", size: 8}
			packet := &mailLocalSelection{lifetime: token, remote: remote}
			h := &EmailHunterHandler{selectionProvider: provider, filterLifetime: token, contentFilter: filter}
			owners := []MailOwnerSelection{{Common: packet, Metadata: &types.EmailMetadata{Subject: "selected first"}}, {Common: packet, Metadata: &types.EmailMetadata{Subject: "selected second"}}}
			switch mode {
			case "one nonmatch":
				owners[1].Metadata.Subject = "other"
			case "missing metadata":
				owners[1].Metadata = nil
			case "foreign lifetime":
				owners[1].Common = &mailLocalSelection{lifetime: &mailLocalFilterLifetime{}, remote: remote}
			case "retired lifetime":
				h.UpdateContentFilter(filter)
			case "zero owners", "no positive filter":
				owners = nil
			}
			selected, err := h.SelectMailOriginalOwners(packet, owners, 1000)
			require.NoError(t, err)
			allowed := mode == "all match" || mode == "no positive filter"
			if allowed {
				require.NotNil(t, selected.Forward)
				require.Equal(t, 1, provider.calls)
				require.Equal(t, 1000-len(owners)*int(unsafe.Sizeof(MailOwnerSelection{})), provider.remaining)
				for _, owner := range provider.owners {
					require.Same(t, remote, owner.Common)
				}
			} else {
				require.Nil(t, selected.Forward)
				require.Zero(t, provider.calls)
			}
		})
	}
}

func TestMailGroupedLocalSelectionBoundsAdapterBeforeProvider(t *testing.T) {
	p := &mailGroupedTestProvider{}
	token := &mailLocalFilterLifetime{}
	snapshot := &mailLocalSelection{lifetime: token}
	h := &EmailHunterHandler{selectionProvider: p, filterLifetime: token}
	owners := []MailOwnerSelection{{Common: snapshot, Metadata: &types.EmailMetadata{}}}
	for _, limit := range []int{-1, 0, int(unsafe.Sizeof(MailOwnerSelection{})) - 1} {
		selected, err := h.SelectMailOriginalOwners(snapshot, owners, limit)
		require.Error(t, err)
		require.Nil(t, selected.Forward)
		require.Zero(t, p.calls)
	}
}

func TestMailGroupedLocalSelectionRejectsOversizedProviderProof(t *testing.T) {
	p := &mailGroupedTestProvider{}
	token := &mailLocalFilterLifetime{}
	snapshot := &mailLocalSelection{lifetime: token}
	h := &EmailHunterHandler{selectionProvider: p, filterLifetime: token}
	owners := []MailOwnerSelection{{Common: snapshot, Metadata: &types.EmailMetadata{}}}
	selected, err := h.SelectMailOriginalOwners(snapshot, owners, int(unsafe.Sizeof(MailOwnerSelection{})))
	require.Error(t, err)
	require.Nil(t, selected.Forward)
	require.Equal(t, 1, p.calls)
	require.Zero(t, p.remaining)
}

func (p *mailGroupedTestProvider) MailOriginalOwnersBudget(MailSelectionSnapshot, int) (int, error) {
	return 1, nil
}

func TestMailGroupedLocalBudgetIncludesAdapterWithoutAllocating(t *testing.T) {
	p := &mailGroupedTestProvider{}
	token := &mailLocalFilterLifetime{}
	snapshot := &mailLocalSelection{lifetime: token}
	h := &EmailHunterHandler{selectionProvider: p, filterLifetime: token}
	owners := []MailOwnerSelection{{Common: snapshot, Metadata: &types.EmailMetadata{}}, {Common: snapshot, Metadata: &types.EmailMetadata{}}}
	budget, err := h.MailOriginalOwnersBudget(snapshot, owners)
	require.NoError(t, err)
	require.Equal(t, 1+len(owners)*int(unsafe.Sizeof(MailOwnerSelection{})), budget)
	require.Zero(t, testing.AllocsPerRun(100, func() {
		_, err := h.MailOriginalOwnersBudget(snapshot, owners)
		if err != nil {
			panic(err)
		}
	}))
	selected, err := h.SelectMailOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.Forward)
	require.Equal(t, 1, p.remaining)
}
