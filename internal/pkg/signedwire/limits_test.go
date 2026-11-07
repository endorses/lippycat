package signedwire

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestConfiguredUpdateCollectionsBeforeAllocation(t *testing.T) {
	for _, message := range []proto.Message{new(management.MediaRuleUpdate), new(learnedrules.LearnedRuleUpdate)} {
		t.Run(string(message.ProtoReflect().Descriptor().FullName()), func(t *testing.T) {
			desc := message.ProtoReflect().Descriptor()
			limits := UpdateLimits{MaxMessageBytes: 1 << 20, MaxRules: 2}
			for _, number := range []int{6, 7} {
				var raw []byte
				if number == 6 {
					raw = encodedBytes(6, nil)
				} else {
					raw = encodedBytes(7, nil)
				}
				require.NoError(t, ValidateWithLimits(bytes.Repeat(raw, 2), desc, limits))
				require.Error(t, ValidateWithLimits(bytes.Repeat(raw, 3), desc, limits))
			}
			// Each population has its own limit, exactly as Receiver.Apply does.
			both := append(bytes.Repeat(encodedBytes(6, nil), 2), bytes.Repeat(encodedBytes(7, nil), 2)...)
			require.NoError(t, ValidateWithLimits(both, desc, limits))
			higher := UpdateLimits{MaxMessageBytes: 1 << 20, MaxRules: 10001}
			require.NoError(t, ValidateWithLimits(bytes.Repeat(encodedBytes(6, nil), 10001), desc, higher), "an explicit larger limit must not become the default count")
			require.Error(t, ValidateWithLimits(bytes.Repeat(encodedBytes(6, nil), 10002), desc, higher))
			for _, invalid := range []UpdateLimits{{}, {MaxMessageBytes: 1}, {MaxRules: 1}, {MaxMessageBytes: -1, MaxRules: 1}, {MaxMessageBytes: 1, MaxRules: -1}} {
				require.Error(t, ValidateWithLimits(nil, desc, invalid))
			}
		})
	}
}

func TestConfiguredUpdateRawByteBoundaryAndMalformedLength(t *testing.T) {
	for _, message := range []proto.Message{new(management.MediaRuleUpdate), new(learnedrules.LearnedRuleUpdate)} {
		desc := message.ProtoReflect().Descriptor()
		raw := encodedBytes(7, []byte("removal"))
		require.NoError(t, ValidateWithLimits(raw, desc, UpdateLimits{MaxMessageBytes: len(raw), MaxRules: 1}))
		require.Error(t, ValidateWithLimits(raw, desc, UpdateLimits{MaxMessageBytes: len(raw) - 1, MaxRules: 1}))
		require.NoError(t, ValidateWithLimits(raw, desc, UpdateLimits{MaxMessageBytes: len(raw) + 1, MaxRules: 1}))
		for _, malformed := range [][]byte{{0x32, 0x80}, {0x32, 0x05, 0}, {0x3a, 0x80}, {0x3a, 0x02, 0}, {0}} {
			require.Error(t, ValidateWithLimits(malformed, desc, UpdateLimits{MaxMessageBytes: 1024, MaxRules: 1}))
		}
	}
}

func TestConfiguredUpdateLimitsDoNotSpreadToOtherMessages(t *testing.T) {
	ordinary := new(management.StatusRequest).ProtoReflect().Descriptor()
	require.NoError(t, ValidateWithLimits([]byte{0xff}, ordinary, UpdateLimits{}), "ordinary stock decoding remains unchanged")
	policy := new(management.PolicySnapshot).ProtoReflect().Descriptor()
	require.NoError(t, ValidateWithLimits(encodedBytes(11, []byte("source")), policy, UpdateLimits{MaxMessageBytes: 1, MaxRules: 1}), "policy keeps its established envelope limits")
	require.Error(t, ValidateWithLimits(append(encodedBytes(2, nil), encodedBytes(2, nil)...), policy, UpdateLimits{}), "existing protected checks remain active")
	proof := new(learnedrules.LearnedBinding).ProtoReflect().Descriptor()
	require.NoError(t, ValidateWithLimits(encodedBytes(14, bytes.Repeat([]byte{0xff}, (1<<20)+1)), proof, UpdateLimits{MaxMessageBytes: 1, MaxRules: 1}), "adapter-defined proof does not inherit the update or media limit")
}
