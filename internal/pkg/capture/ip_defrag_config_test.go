package capture

import (
	"context"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func fragmentConfigYAML(t *testing.T, text string) *viper.Viper {
	t.Helper()
	v := viper.New()
	path := filepath.Join(t.TempDir(), "fragments.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	return v
}
func TestIPDefragPortableConfiguration(t *testing.T) {
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		t.Run(family, func(t *testing.T) {
			resolve := func(v *viper.Viper) (int, time.Duration, error) {
				if family == "ipv4_defrag" {
					c, e := ResolveIPv4DefragConfig(v)
					return c.MaxDatagrams, c.StaleAge, e
				}
				c, e := ResolveIPv6DefragConfig(v)
				return c.MaxDatagrams, c.StaleAge, e
			}
			count, age, err := resolve(viper.New())
			require.NoError(t, err)
			require.Equal(t, 4096, count)
			require.Equal(t, 30*time.Second, age)
			v := fragmentConfigYAML(t, family+":\n  max_datagrams: 4\n  max_fragments: 8\n  max_fragments_per_datagram: 2\n  max_payload_bytes: 1024\n  stale_age: 7s\n")
			count, age, err = resolve(v)
			require.NoError(t, err)
			require.Equal(t, 4, count)
			require.Equal(t, 7*time.Second, age)
			t.Setenv("LIPPYCAT_"+envKey(family+".max_datagrams"), "6")
			t.Setenv("LIPPYCAT_"+envKey(family+".stale_age"), "9s")
			count, age, err = resolve(v)
			require.NoError(t, err)
			require.Equal(t, 6, count)
			require.Equal(t, 9*time.Second, age)
			v.Set(family+".max_datagrams", "bad")
			v.Set(family+".stale_age", false)
			_, _, err = resolve(v)
			require.NoError(t, err, "selected environment overrides unused malformed YAML")
		})
	}
}
func TestIPDefragConfigurationRejectsExplicitInvalidValues(t *testing.T) {
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		resolve := func(v *viper.Viper) error {
			if family == "ipv4_defrag" {
				_, e := ResolveIPv4DefragConfig(v)
				return e
			}
			_, e := ResolveIPv6DefragConfig(v)
			return e
		}
		keys := []string{"max_datagrams", "max_fragments", "max_fragments_per_datagram", "max_payload_bytes", "stale_age"}
		if family == "ipv4_defrag" {
			keys = append(keys, "sweep_interval")
		}
		for _, key := range keys {
			values := []string{"0", "-1", "true", "1.5", "null", "[]", "{}", "'SECRET-invalid'", "'18446744073709551616'"}
			if key == "stale_age" || key == "sweep_interval" {
				values = append(values, "'0s'", "'-1s'", "''", "'"+durationfixture.Overflow()+"'")
			}
			for _, raw := range values {
				t.Run(family+"/"+key+"/"+raw, func(t *testing.T) {
					err := resolve(fragmentConfigYAML(t, fmt.Sprintf("%s:\n  %s: %s\n", family, key, raw)))
					require.ErrorContains(t, err, family+"."+key)
					require.NotContains(t, err.Error(), "SECRET")
				})
			}
		}
		for _, raw := range []string{"null", "false", "[]", "SECRET-invalid"} {
			t.Run(family+"/section/"+raw, func(t *testing.T) {
				require.ErrorContains(t, resolve(fragmentConfigYAML(t, family+": "+raw+"\n")), family)
			})
		}
		for _, value := range []string{"", "0", "-1", "true", "1.5", "18446744073709551616"} {
			t.Run(family+"/env/"+value, func(t *testing.T) {
				t.Setenv("LIPPYCAT_"+envKey(family+".max_datagrams"), value)
				require.ErrorContains(t, resolve(viper.New()), family+".max_datagrams")
			})
		}
	}
}
func TestIPDefragTypedCapturePrecedenceAndFrozenDefaults(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("ipv4_defrag", false)
	viper.Set("ipv6_defrag", false)
	c4 := IPv4DefragConfig{MaxDatagrams: 2}
	c6 := IPv6DefragConfig{MaxDatagrams: 3}
	options, err := resolveIPv4CaptureOptions([]CaptureOptions{{IPv4Defrag: c4, IPv6Defrag: c6}})
	require.NoError(t, err)
	require.Equal(t, 2, options[0].IPv4Defrag.MaxDatagrams)
	require.Equal(t, 3, options[0].IPv6Defrag.MaxDatagrams)
	_, err = resolveIPv4CaptureOptions([]CaptureOptions{{OnOriginalRecord: func() {}}})
	require.ErrorContains(t, err, "ipv4_defrag")
	viper.Reset()
	viper.Set("ipv4_defrag.max_datagrams", 7)
	viper.Set("ipv6_defrag.max_datagrams", 9)
	options, err = resolveIPv4CaptureOptions([]CaptureOptions{{OnOriginalRecord: func() {}}})
	require.NoError(t, err)
	require.Equal(t, 7, options[0].IPv4Defrag.MaxDatagrams)
	require.Equal(t, 9, options[0].IPv6Defrag.MaxDatagrams)
	viper.Set("ipv4_defrag.max_datagrams", 0)
	viper.Set("ipv6_defrag.max_datagrams", 0)
	require.Equal(t, 7, options[0].IPv4Defrag.MaxDatagrams)
	require.Equal(t, 9, options[0].IPv6Defrag.MaxDatagrams)
}
func TestIPDefragOrderedPassSnapshotsBothFamilies(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("ipv4_defrag.max_datagrams", 7)
	viper.Set("ipv6_defrag.max_datagrams", 9)
	ctx, err := withOfflineFragmentPools(t.Context())
	require.NoError(t, err)
	viper.Set("ipv4_defrag", false)
	viper.Set("ipv6_defrag", false)
	c4, err := offlineIPv4Config(ctx)
	require.NoError(t, err)
	require.Equal(t, 7, c4.MaxDatagrams)
	first, err := offlineIPv6Owner(ctx)
	require.NoError(t, err)
	defer first.Close()
	second, err := offlineIPv6Owner(ctx)
	require.NoError(t, err)
	defer second.Close()
	require.Equal(t, 9, first.pool.config.MaxDatagrams)
	require.Same(t, first.pool, second.pool)
	explicit := WithIPv4DefragConfig(WithIPv6DefragConfig(context.Background(), IPv6DefragConfig{MaxDatagrams: 3}), IPv4DefragConfig{MaxDatagrams: 2})
	owned, err := withOfflineFragmentPools(explicit)
	require.NoError(t, err)
	c4, err = offlineIPv4Config(owned)
	require.NoError(t, err)
	require.Equal(t, 2, c4.MaxDatagrams)
	owner, err := offlineIPv6Owner(owned)
	require.NoError(t, err)
	defer owner.Close()
	require.Equal(t, 3, owner.pool.config.MaxDatagrams)
}

func TestIPDefragConfigurationNullPresenceAndEnvironment(t *testing.T) {
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		resolve := func(v *viper.Viper) error {
			if family == "ipv4_defrag" {
				_, e := ResolveIPv4DefragConfig(v)
				return e
			}
			_, e := ResolveIPv6DefragConfig(v)
			return e
		}
		t.Run(family, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(family+": null\n")))
			require.ErrorContains(t, resolve(v), family)
			for _, section := range []bool{false, true} {
				v = viper.New()
				v.SetDefault(family+".max_datagrams", 4096)
				path := filepath.Join(t.TempDir(), "masked.yaml")
				text := family + ":\n  max_datagrams: null\n"
				if section {
					text = family + ": null\n"
				}
				require.NoError(t, os.WriteFile(path, []byte(text), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(v, path))
				require.ErrorContains(t, resolve(v), family)
			}
			v = fragmentConfigYAML(t, family+":\n  max_datagrams: null\n")
			t.Setenv("LIPPYCAT_"+envKey(family+".max_datagrams"), "7")
			require.NoError(t, resolve(v), "explicit environment overrides a null leaf")
		})
	}
}
func TestIPDefragPortableLimitsAffectOrderedReconstruction(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, ipv6 := range []bool{false, true} {
		family := "ipv4_defrag"
		if ipv6 {
			family = "ipv6_defrag"
		}
		for _, tc := range []struct {
			name  string
			gap   time.Duration
			bytes string
			want  int
		}{{"before deadline", time.Second / 2, "16777216", 1}, {"inclusive expiry", time.Second, "16777216", 0}, {"payload refusal", 0, "8", 0}} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				viper.Reset()
				t.Setenv("LIPPYCAT_"+envKey(family+".stale_age"), "1s")
				t.Setenv("LIPPYCAT_"+envKey(family+".max_payload_bytes"), tc.bytes)
				frames := udpFragmentFrames(t, ipv6, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
				path := filepath.Join(t.TempDir(), "fragments.pcap")
				f, err := os.Create(path)
				require.NoError(t, err)
				writer := pcapgo.NewWriter(f)
				require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
				for i, frame := range frames {
					at := time.Unix(100, 0)
					if i == 1 {
						at = at.Add(tc.gap)
					}
					require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame))
				}
				require.NoError(t, f.Close())
				f, err = os.Open(path)
				require.NoError(t, err)
				defer f.Close()
				packets, err := readAllPacketsFromDevice(pcaptypes.CreateOfflineInterface(f), "")
				if tc.bytes == "8" {
					require.ErrorContains(t, err, "reassembly")
				} else {
					require.NoError(t, err)
				}
				require.Len(t, packets, tc.want)
			})
		}
	}
}

func TestIPDefragCaptureOptionsReusePreservesCallerAndNewActivationLimits(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	input := []CaptureOptions{{OnOriginalRecord: func() {}}}
	viper.Set("ipv4_defrag.max_datagrams", 7)
	viper.Set("ipv6_defrag.max_datagrams", 9)
	first, err := resolveIPv4CaptureOptions(input)
	require.NoError(t, err)
	require.Equal(t, IPv4DefragConfig{}, input[0].IPv4Defrag)
	require.Equal(t, IPv6DefragConfig{}, input[0].IPv6Defrag)
	viper.Set("ipv4_defrag.max_datagrams", 11)
	viper.Set("ipv6_defrag.max_datagrams", 13)
	second, err := resolveIPv4CaptureOptions(input)
	require.NoError(t, err)
	require.Equal(t, 7, first[0].IPv4Defrag.MaxDatagrams)
	require.Equal(t, 9, first[0].IPv6Defrag.MaxDatagrams)
	require.Equal(t, 11, second[0].IPv4Defrag.MaxDatagrams)
	require.Equal(t, 13, second[0].IPv6Defrag.MaxDatagrams)
	const readers = 16
	var wg sync.WaitGroup
	results := make(chan error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := resolveIPv4CaptureOptions(input)
			if err == nil && (out[0].IPv4Defrag.MaxDatagrams != 11 || out[0].IPv6Defrag.MaxDatagrams != 13) {
				err = fmt.Errorf("incorrect activation limits")
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	require.Equal(t, IPv4DefragConfig{}, input[0].IPv4Defrag)
	require.Equal(t, IPv6DefragConfig{}, input[0].IPv6Defrag)
}
