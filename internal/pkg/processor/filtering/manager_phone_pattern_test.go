package filtering

import (
	"github.com/endorses/lippycat/api/gen/management"
	shared "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
	"time"
)

type phoneCapabilityProvider struct{}

func (phoneCapabilityProvider) GetCapabilities(string) *management.HunterCapabilities {
	return &management.HunterCapabilities{FilterTypes: []string{"phone_number"}}
}

func TestManagerPhoneValidationPrecedesPersistenceAndPublication(t *testing.T) {
	store := &transactionPersistence{}
	manager := NewManager("unused", store, phoneCapabilityProvider{}, nil, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	updates := manager.AddChannel("hunter")
	defer manager.RemoveChannel("hunter", updates)
	original := &management.Filter{Id: "phone", Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "tel:+49 123-456789", Enabled: true}
	accepted, _, err := manager.UpdateCommitted(original)
	require.NoError(t, err)
	canonical, err := shared.CanonicalizePhonePattern(original.Pattern)
	require.NoError(t, err)
	require.Equal(t, canonical, accepted.Pattern)
	require.Equal(t, "tel:+49 123-456789", original.Pattern, "normalization must detach caller state")
	select {
	case update := <-updates:
		require.Equal(t, canonical, update.Filter.Pattern)
	case <-time.After(time.Second):
		t.Fatal("canonical phone selector not published")
	}
	before := manager.GetAll()
	saves := store.saves
	for _, pattern := range []string{"12x34", "00", "011", "*00*", "12*34", "\\*123", "sip:alice123@domain.com", "1234%31"} {
		candidate := proto.Clone(original).(*management.Filter)
		candidate.Pattern = pattern
		rejected, count, err := manager.UpdateCommitted(candidate)
		require.ErrorIs(t, err, ErrFilterInvalid)
		require.Nil(t, rejected)
		require.Zero(t, count)
		require.Equal(t, saves, store.saves, "raw rejection must precede store publication")
		require.True(t, proto.Equal(before[0], manager.GetAll()[0]))
		select {
		case <-updates:
			t.Fatal("invalid phone pattern reached subscriber")
		default:
		}
	}
}
