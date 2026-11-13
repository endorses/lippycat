//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/endorses/lippycat/internal/pkg/voip/sipusers"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func tapLocalSIPMessage(user, id, method, body string) []byte {
	content := ""
	if body != "" {
		content = "Content-Type: application/sdp\r\n"
	}
	return []byte(fmt.Sprintf("%s sip:callee@example.test SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-%s\r\nFrom: <sip:%s@example.test>;tag=origin\r\nTo: <sip:callee@example.test>;tag=remote\r\nCall-ID: %s\r\nCSeq: 1 %s\r\n%sContent-Length: %d\r\n\r\n%s", method, id, user, id, method, content, len(body), body))
}

func tapLocalSIPUDP(t *testing.T, payload []byte, media bool, ordinal int) capture.PacketInfo {
	t.Helper()
	info := tapAdmissionPacket(t, "capture", payload, media)
	info.LinkType = layers.LinkTypeRaw
	info.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(ordinal), 987654321), CaptureLength: len(info.Packet.Data()), Length: len(info.Packet.Data())}
	return info
}

type tapLocalSIPOutput struct {
	data []byte
	ci   gopacket.CaptureInfo
	link layers.LinkType
}

func tapLocalSIPReadOutput(t *testing.T, path string) []tapLocalSIPOutput {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil // A writer may remain unopened when every record is rejected.
	}
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	if err == io.EOF {
		return nil
	}
	require.NoError(t, err)
	var out []tapLocalSIPOutput
	for {
		b, ci, err := r.ReadPacketData()
		if err == io.EOF {
			return out
		}
		require.NoError(t, err)
		out = append(out, tapLocalSIPOutput{data: append([]byte(nil), b...), ci: ci, link: r.LinkType()})
	}
}

// This is the command's actual native routing/source/processor/PCAP path. Local
// selectors remain separate from the managed filter file and its identifiers.
type tapLocalSIPAuthority struct {
	media    voip.MediaPolicy
	resolver voip.RemoteMediaResolver
}

func tapLocalSIPRun(t *testing.T, frames []capture.PacketInfo, users []string, policy string, managedIP bool, signalling voip.SignallingPolicy, passes uint32, authorities ...tapLocalSIPAuthority) []tapLocalSIPOutput {
	t.Helper()
	tapNativeTLSSettings(t, policy)
	dir := t.TempDir()
	input := tapFileIsolationPCAP(t, frames)
	output, filterFile := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "managed", "filters.yaml")
	if managedIP {
		require.NoError(t, os.Mkdir(filepath.Dir(filterFile), 0700))
		require.NoError(t, filtering.WriteFile(filterFile, map[string]*management.Filter{"network": {Id: "network", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}))
	}
	config := processor.Config{ProcessorID: "tap-local-sip", ListenAddr: "127.0.0.1:0", FilterFile: filterFile, WriteFile: output, GracefulShutdownTimeout: time.Second}
	runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("voip"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
		c.Interfaces, c.OfflineFiles = nil, []string{input}
		c.Snaplen, c.BatchSize, c.BufferSize, c.BatchBuffer = 0, 100, 32, 2
		c.BatchTimeout = time.Hour
		if passes > 1 {
			c.OfflinePasses = &passes
		}
	}})
	require.NoError(t, err)
	t.Cleanup(runtime.appFilter.Close)
	t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
	selector, err := sipusers.NewSelector(users)
	require.NoError(t, err)
	pc := voipprocessor.DefaultConfig()
	pc.ApplicationFilter, pc.NeedFilterIDs, pc.LocalSIPSelector = runtime.appFilter, true, selector
	streams := voip.WithSIPRetention(*voip.DefaultConfig())
	require.NoError(t, runtime.localSource.SetSIPRetention(streams.SIPRetention))
	authority := tapLocalSIPAuthority{media: voip.MediaLocal}
	if len(authorities) != 0 {
		authority = authorities[0]
	}
	policies := voip.CapturePolicies{Signalling: signalling, Media: authority.media}
	require.NoError(t, runtime.localSource.SetCapturePolicies(policies, authority.resolver))
	runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
		return newTapVoIPCapturePass(ctx, runtime.localSource, pc, streams, 1, nil, time.Millisecond, []string{"capture"}, tapVoIPSourcePolicy{Policies: policies, Resolver: authority.resolver})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, runtime.runWithContext(ctx, "local SIP selection test", config))
	require.False(t, runtime.localSource.IsStarted())
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Allocations)
	require.Zero(t, streams.SIPRetention.Snapshot().PayloadBytes)
	require.Zero(t, streams.SIPRetention.Snapshot().MetadataBytes)
	return tapLocalSIPReadOutput(t, output)
}

// The resolver supplies independent processor authority. Local captured dialog
// evidence must additionally qualify it; the remote lifetime is never a native
// registry capability, and this fixture supplies no synthetic managed IDs.
type tapLocalSIPRemoteResolver struct {
	active bool
	proof  voip.RemoteCallAssociation
}

func (r *tapLocalSIPRemoteResolver) ResolveMedia(packet gopacket.Packet, _ string) (voip.RemoteCallAssociation, bool) {
	udp, ok := packet.TransportLayer().(*layers.UDP)
	return r.proof, r.active && ok && udp.SrcPort == 10000 && udp.DstPort == 20000
}
func (*tapLocalSIPRemoteResolver) ResolveSignalling(sharedsip.Event, gopacket.Packet, string) (voip.RemoteCallAssociation, bool) {
	return voip.RemoteCallAssociation{}, false
}

func TestTapVoIPLocalUserConjoinsProcessorMediaAtActualSource(t *testing.T) {
	sdp := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
	rtp := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
	for _, tc := range []struct {
		name, from, to, user string
		active               bool
		want                 []int
	}{
		{name: "exact processor dialog and local qualification", from: "origin", to: "remote", user: "alice", active: true, want: []int{1, 2}},
		{name: "processor authority cannot bypass local user", from: "origin", to: "remote", user: "bob", active: true},
		{name: "different processor dialog cannot borrow local qualification", from: "other-origin", to: "other-remote", user: "alice", active: true, want: []int{1}},
		{name: "incomplete processor dialog cannot borrow local qualification", user: "alice", active: true, want: []int{1}},
		{name: "local qualification cannot replace processor authority", from: "origin", to: "remote", user: "alice", want: []int{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := []capture.PacketInfo{
				tapLocalSIPUDP(t, rtp, true, 0),
				tapLocalSIPUDP(t, tapLocalSIPMessage(tc.user, "remote-qualified", "INVITE", sdp), false, 1),
				tapLocalSIPUDP(t, rtp, true, 2),
			}
			resolver := &tapLocalSIPRemoteResolver{active: tc.active, proof: voip.RemoteCallAssociation{CallID: "remote-qualified", FromTag: tc.from, ToTag: tc.to, Lifetime: callregistry.Lifetime{Session: 700, Generation: 1}}}
			out := tapLocalSIPRun(t, frames, []string{"alice"}, "deny", false, voip.SignallingAll, 1, tapLocalSIPAuthority{media: voip.MediaProcessor, resolver: resolver})
			require.Equal(t, len(tc.want), len(out), "selected physical packet count")
			for i, index := range tc.want {
				require.Equal(t, frames[index].Packet.Data(), out[i].data)
				require.True(t, frames[index].Packet.Metadata().Timestamp.Equal(out[i].ci.Timestamp))
			}
		})
	}
}

func TestTapVoIPLocalUserActualUDPAndSplitTCPSelection(t *testing.T) {
	for _, transport := range []string{"UDP", "split TCP"} {
		for _, tc := range []struct {
			name, user, policy string
			local              []string
			ip, want           bool
			signalling         voip.SignallingPolicy
		}{
			{name: "local with explicit empty-policy allowance", user: "alice", policy: "allow", local: []string{"alice"}, want: true},
			{name: "local miss cannot borrow empty-policy allowance", user: "bob", policy: "allow", local: []string{"alice"}},
			{name: "local with managed IP", user: "alice", policy: "deny", local: []string{"alice"}, ip: true, want: true},
			{name: "local miss cannot borrow managed IP", user: "bob", policy: "deny", local: []string{"alice"}, ip: true},
			{name: "local match cannot override no-filter denial", user: "alice", policy: "deny", local: []string{"alice"}},
			{name: "empty local selector preserves allowance", user: "bob", policy: "allow", want: true},
			{name: "empty local selector preserves denial", user: "bob", policy: "deny"},
			{name: "all signalling still requires local match", user: "bob", policy: "allow", local: []string{"alice"}, signalling: voip.SignallingAll},
			{name: "all signalling accepts local match", user: "alice", policy: "allow", local: []string{"alice"}, signalling: voip.SignallingAll, want: true},
			{name: "none signalling suppresses local match", user: "alice", policy: "allow", local: []string{"alice"}, signalling: voip.SignallingNone},
		} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				message := tapLocalSIPMessage(tc.user, "selected-call", "INVITE", "")
				frames := []capture.PacketInfo{tapLocalSIPUDP(t, message, false, 0)}
				if transport == "split TCP" {
					cut := strings.Index(string(message), tc.user) + 2
					frames = []capture.PacketInfo{tapTCPPacket(t, "capture", 100, message[:cut], time.Unix(100, 987654321)), tapTCPPacket(t, "capture", 100+uint32(cut), message[cut:], time.Unix(101, 987654321))}
					for _, frame := range frames {
						frame.Packet.Metadata().CaptureLength, frame.Packet.Metadata().Length = len(frame.Packet.Data()), len(frame.Packet.Data())
					}
				}
				out := tapLocalSIPRun(t, frames, tc.local, tc.policy, tc.ip, tc.signalling, 1)
				if !tc.want {
					require.Empty(t, out)
					return
				}
				require.Equal(t, 1, len(out), "selected SIP message count")
				if transport == "UDP" {
					require.Equal(t, frames[0].Packet.Data(), out[0].data, "UDP publication must preserve the original capture")
					require.Equal(t, frames[0].Packet.Metadata().CaptureInfo.CaptureLength, out[0].ci.CaptureLength)
					require.Equal(t, frames[0].Packet.Metadata().CaptureInfo.Length, out[0].ci.Length)
				} else {
					decoded := gopacket.NewPacket(out[0].data, out[0].link, gopacket.Default)
					require.Nil(t, decoded.ErrorLayer())
					require.NotNil(t, decoded.Layer(layers.LayerTypeTCP))
					require.Equal(t, message, decoded.TransportLayer().LayerPayload(), "TCP publication retains the existing complete-message synthesized view")
				}
				require.True(t, frames[len(frames)-1].Packet.Metadata().Timestamp.Equal(out[0].ci.Timestamp), "publication must retain the completing capture timestamp")
			})
		}
	}
}

func TestTapVoIPLocalQualifiedDialogAndMediaActualOutput(t *testing.T) {
	sdp := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
	rtp := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
	for _, tc := range []struct {
		name       string
		users      []string
		ambiguous  bool
		wrongTags  bool
		passes     uint32
		signalling voip.SignallingPolicy
		want       []int
	}{
		{name: "qualified initial then identity-free signaling and media", users: []string{"alice"}, want: []int{1, 2, 3}},
		{name: "managed IP cannot qualify another local user", users: []string{"bob"}},
		{name: "different dialog tags cannot borrow local qualification", users: []string{"alice"}, wrongTags: true, want: []int{1, 3}},
		{name: "none signaling still allows qualified media", users: []string{"alice"}, signalling: voip.SignallingNone, want: []int{3}},
		{name: "ambiguous media has no arbitrary local owner", users: []string{"alice"}, ambiguous: true, want: []int{1, 2, 3}},
		{name: "two independent replay passes", users: []string{"alice"}, passes: 2, want: []int{1, 2, 3, 1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := []capture.PacketInfo{
				tapLocalSIPUDP(t, rtp, true, 0), // Orphan media cannot borrow managed IP.
				tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "qualified", "INVITE", sdp), false, 1),
				tapLocalSIPUDP(t, tapLocalSIPMessage("unknown", "qualified", "UPDATE", ""), false, 2),
				tapLocalSIPUDP(t, rtp, true, 3),
			}
			if tc.wrongTags {
				message := strings.ReplaceAll(string(tapLocalSIPMessage("unknown", "qualified", "UPDATE", "")), ";tag=origin", ";tag=unrelated-origin")
				message = strings.ReplaceAll(message, ";tag=remote", ";tag=unrelated-remote")
				frames[2] = tapLocalSIPUDP(t, []byte(message), false, 2)
			}
			if tc.ambiguous {
				frames[3] = tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "other-qualified", "INVITE", sdp), false, 3)
				frames = append(frames, tapLocalSIPUDP(t, rtp, true, 4))
			}
			out := tapLocalSIPRun(t, frames, tc.users, "deny", true, tc.signalling, tc.passes)
			require.Equal(t, len(tc.want), len(out), "selected physical packet count")
			for i, index := range tc.want {
				require.Equal(t, frames[index].Packet.Data(), out[i].data)
				require.Equal(t, frames[index].Packet.Metadata().CaptureLength, out[i].ci.CaptureLength)
				require.Equal(t, frames[index].Packet.Metadata().Length, out[i].ci.Length)
				require.True(t, frames[index].Packet.Metadata().Timestamp.Equal(out[i].ci.Timestamp))
			}
		})
	}
}

func TestTapVoIPLocalQualificationCannotCrossRuntime(t *testing.T) {
	sdp := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
	rtp := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
	first := []capture.PacketInfo{
		tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "reused-visible-id", "INVITE", sdp), false, 0),
		tapLocalSIPUDP(t, rtp, true, 1),
	}
	accepted := tapLocalSIPRun(t, first, []string{"alice"}, "deny", true, voip.SignallingMatched, 1)
	require.Equal(t, 2, len(accepted), "initial runtime's selected packet count")
	for i := range first {
		require.Equal(t, first[i].Packet.Data(), accepted[i].data)
	}
	second := []capture.PacketInfo{
		tapLocalSIPUDP(t, tapLocalSIPMessage("unknown", "reused-visible-id", "UPDATE", sdp), false, 0),
		tapLocalSIPUDP(t, rtp, true, 1),
	}
	require.Empty(t, tapLocalSIPRun(t, second, []string{"alice"}, "deny", true, voip.SignallingMatched, 1), "a new runtime cannot inherit the old local user or endpoint qualification")
	third := []capture.PacketInfo{tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "reused-visible-id", "INVITE", ""), false, 0)}
	require.Empty(t, tapLocalSIPRun(t, third, []string{"bob"}, "allow", false, voip.SignallingMatched, 1), "an earlier runtime's immutable selector cannot become this runtime's selector")
}

func TestTapVoIPLocalQualificationExpiresBeforeReusedCallID(t *testing.T) {
	sdp := "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 10000 RTP/AVP 0\r\n"
	rtp := []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
	frames := []capture.PacketInfo{
		tapLocalSIPUDP(t, tapLocalSIPMessage("alice", "expired-visible-id", "INVITE", sdp), false, 0),
		tapLocalSIPUDP(t, rtp, true, 1),
		tapLocalSIPUDP(t, tapLocalSIPMessage("unknown", "expired-visible-id", "INVITE", sdp), false, 3600),
		tapLocalSIPUDP(t, rtp, true, 3601),
	}
	out := tapLocalSIPRun(t, frames, []string{"alice"}, "deny", true, voip.SignallingMatched, 1)
	require.Equal(t, 2, len(out), "expired local qualification cannot be revived by the same visible Call-ID or SDP endpoint")
	for i := range out {
		require.Equal(t, frames[i].Packet.Data(), out[i].data)
		require.True(t, frames[i].Packet.Metadata().Timestamp.Equal(out[i].ci.Timestamp))
	}
}

func TestTapVoIPLocalQualifiedPersistentTCPDialog(t *testing.T) {
	for _, managedIP := range []bool{false, true} {
		t.Run(fmt.Sprintf("managed-IP=%t", managedIP), func(t *testing.T) {
			initial := tapLocalSIPMessage("alice", "persistent-local", "INVITE", "")
			inherited := tapLocalSIPMessage("unknown", "persistent-local", "UPDATE", "")
			wrong := strings.ReplaceAll(string(inherited), ";tag=origin", ";tag=unrelated-origin")
			wrong = strings.ReplaceAll(wrong, ";tag=remote", ";tag=unrelated-remote")
			var frames []capture.PacketInfo
			sequence := uint32(100)
			for _, message := range [][]byte{initial, inherited, []byte(wrong)} {
				cut := len(message) / 2
				for _, part := range [][]byte{message[:cut], message[cut:]} {
					frame := tapTCPPacket(t, "capture", sequence, part, time.Unix(100+int64(len(frames)), 987654321))
					frame.Packet.Metadata().CaptureLength, frame.Packet.Metadata().Length = len(frame.Packet.Data()), len(frame.Packet.Data())
					frames = append(frames, frame)
					sequence += uint32(len(part))
				}
			}
			policy := "allow"
			if managedIP {
				policy = "deny"
			}
			out := tapLocalSIPRun(t, frames, []string{"alice"}, policy, managedIP, voip.SignallingMatched, 1)
			require.Equal(t, 2, len(out), "only the qualified exact dialog may inherit the initial local match")
			for i, message := range [][]byte{initial, inherited} {
				packet := gopacket.NewPacket(out[i].data, out[i].link, gopacket.Default)
				require.Nil(t, packet.ErrorLayer())
				require.NotNil(t, packet.Layer(layers.LayerTypeTCP))
				require.Equal(t, message, packet.TransportLayer().LayerPayload())
				require.True(t, frames[2*i+1].Packet.Metadata().Timestamp.Equal(out[i].ci.Timestamp))
			}
		})
	}
}
