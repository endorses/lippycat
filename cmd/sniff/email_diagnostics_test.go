//go:build cli || all

package sniff

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEmailStartupDiagnosticsExcludeSelectedContent(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	for _, leaf := range []string{"address_pattern", "sender_pattern", "recipient_pattern", "subject_pattern", "mailbox_pattern", "command_pattern"} {
		viper.Set("email."+leaf, "PRIVATE-"+leaf)
	}
	viper.Set("email.keywords", []string{"PRIVATE-keyword"})
	var output bytes.Buffer
	logger.UseFile(&output)
	t.Cleanup(logger.Enable)
	logEmailSniffConfiguration("smtp", "tcp port 25")
	require.NotContains(t, output.String(), "PRIVATE")
	var record map[string]any
	require.NoError(t, json.Unmarshal(output.Bytes(), &record))
	counts, ok := record["content_filters"].(map[string]any)
	require.True(t, ok)
	require.Len(t, counts, 7)
	for _, value := range counts {
		require.EqualValues(t, 1, value)
	}
}
