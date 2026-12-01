package hunterconfig

import "github.com/endorses/lippycat/internal/pkg/cmdutil"

var PreserveFragmentedTCPOriginalsSetting = cmdutil.BoolSetting{
	Key: "hunter.voip.preserve_fragmented_tcp_originals", Flag: "preserve-fragmented-tcp-originals",
	Environment: "LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS", EnvironmentPrefix: "LIPPYCAT",
}
