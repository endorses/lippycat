//go:build linux

package pcaptypes

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The Linux packet ring appears as a mapping of the capture socket; raw
// AF_PACKET instead reports twice the requested receive bytes via SO_RCVBUF.
func TestOwnedKernelBufferAtLinuxActivation(t *testing.T) {
	if os.Getenv("LIPPYCAT_TEST_KERNEL_CAPTURE_NETNS") != "1" {
		t.Skip("requires isolated Linux network namespace with loopback up")
	}
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	viper.Set("pcap_buffer_size", 65536)
	for _, name := range []string{"pcap", "kernel"} {
		t.Run(name, func(t *testing.T) {
			source := &liveInterface{Device: "lo"}
			size := 4 * 1024 * 1024
			if name == "kernel" {
				size = 32768
			}
			require.NoError(t, source.ConfigureKernelBuffer(size))
			if name == "kernel" {
				require.NoError(t, source.SetKernelHandle())
			} else {
				require.NoError(t, source.SetHandle())
			}
			handle, err := source.Handle()
			require.NoError(t, err)
			defer handle.Close()

			entries, err := os.ReadDir("/proc/self/fd")
			require.NoError(t, err)
			for _, entry := range entries {
				fd, err := strconv.Atoi(entry.Name())
				require.NoError(t, err)
				domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
				if err != nil || domain != unix.AF_PACKET {
					continue
				}
				if name == "kernel" {
					actual, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
					require.NoError(t, err)
					require.Equal(t, 2*size, actual)
				} else {
					target, err := os.Readlink("/proc/self/fd/" + entry.Name())
					require.NoError(t, err)
					maps, err := os.ReadFile("/proc/self/maps")
					require.NoError(t, err)
					var mapped uint64
					for _, line := range strings.Split(string(maps), "\n") {
						if !strings.HasSuffix(line, target) {
							continue
						}
						var low, high uint64
						_, err := fmt.Sscanf(line, "%x-%x", &low, &high)
						require.NoError(t, err)
						mapped += high - low
					}
					require.Equal(t, uint64(size), mapped, "libpcap receive ring")
				}
				return
			}
			t.Fatal("activated packet socket not found")
		})
	}
}
