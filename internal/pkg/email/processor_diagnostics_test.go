//go:build hunter || all

package email

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestEmailPacketDiagnosticsExcludeContent(t *testing.T) {
	var output bytes.Buffer
	logger.UseFile(&output)
	t.Cleanup(logger.Enable)
	for _, allow := range []bool{true, false} {
		patterns := []string{"does-not-match"}
		if allow {
			patterns = nil
		}
		p := NewProcessor(nil, ProcessorConfig{AddressPatterns: patterns})
		for _, command := range []string{"MAIL FROM:<private-sender@example.test>\r\n", "RCPT TO:<private-recipient@example.test>\r\n", "AUTH PLAIN private-auth\r\n"} {
			require.Equal(t, allow, p.ProcessPacket(processorMailPacket(t, observationscope.Scope{}, 100, false, command, time.Unix(100, 0))))
		}
	}
	records := json.NewDecoder(bytes.NewReader(output.Bytes()))
	count := 0
	for records.More() {
		var record map[string]any
		require.NoError(t, records.Decode(&record))
		count++
		for key := range record {
			require.Contains(t, []string{"time", "level", "msg", "command", "response_code"}, key)
		}
	}
	require.Equal(t, 6, count)
	require.NotContains(t, output.String(), "private-")
	require.NotContains(t, output.String(), "example.test")
}
