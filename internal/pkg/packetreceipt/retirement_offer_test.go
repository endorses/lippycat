package packetreceipt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestStoreRejectsRetirementOfferWithoutChangingAcceptance(t *testing.T) {
	loss := func(generation, sequence uint64) *data.ReliablePacketMessage {
		message := custodyTestMessage(1)
		message.Batch = nil
		message.LossGeneration = generation
		message.Losses = []*data.RawPacketLossRange{{First: sequence, Last: sequence}}
		return message
	}
	for _, test := range []struct {
		name      string
		seed      *data.ReliablePacketMessage
		candidate *data.ReliablePacketMessage
		duplicate bool
	}{
		{name: "new batch", candidate: custodyTestMessage(1)},
		{name: "existing batch", seed: custodyTestMessage(1), candidate: custodyTestMessage(2)},
		{name: "duplicate batch", seed: custodyTestMessage(1), candidate: custodyTestMessage(1), duplicate: true},
		{name: "new loss", candidate: loss(1, 1)},
		{name: "existing loss", seed: loss(1, 1), candidate: loss(2, 2)},
		{name: "duplicate loss", seed: loss(1, 1), candidate: loss(1, 1), duplicate: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := custodyTestConfig(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			if test.seed != nil {
				_, duplicate, err := store.Accept(test.seed)
				require.NoError(t, err)
				require.False(t, duplicate)
			}
			before := store.clone()
			checkpoint := filepath.Join(config.Directory, custodyName)
			beforeDisk, err := os.ReadFile(checkpoint)
			require.NoError(t, err)
			for _, version := range []uint32{SessionRetirementVersion, SessionRetirementVersion + 1} {
				test.candidate.SessionRetirementVersion = version
				receipt, duplicate, err := store.Accept(test.candidate)
				require.ErrorContains(t, err, "negotiation is open-only")
				require.Nil(t, receipt)
				require.False(t, duplicate)
				require.Equal(t, before, store.clone(), "rejected negotiation must not change custody state")
				afterDisk, err := os.ReadFile(checkpoint)
				require.NoError(t, err)
				require.Equal(t, beforeDisk, afterDisk, "rejected negotiation must not publish a checkpoint")
			}
			test.candidate.SessionRetirementVersion = 0
			receipt, duplicate, err := store.Accept(test.candidate)
			require.NoError(t, err)
			require.NotNil(t, receipt)
			require.Equal(t, test.duplicate, duplicate)
		})
	}
}
