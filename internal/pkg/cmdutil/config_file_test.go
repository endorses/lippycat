package cmdutil

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func writeConfiguration(t *testing.T, path, contents string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
}

func TestAutomaticConfigFilePriority(t *testing.T) {
	for _, first := range []string{".config/lippycat/config.yaml", ".config/lippycat.yaml", ".lippycat.yaml", ""} {
		t.Run(first, func(t *testing.T) {
			home := t.TempDir()
			// Similar names and other Viper-supported extensions are not candidates.
			writeConfiguration(t, filepath.Join(home, ".config", "config.yaml"), "chosen: unrelated\n")
			writeConfiguration(t, filepath.Join(home, ".config", "lippycat", "config.json"), `{"chosen":"unrelated"}`)
			writeConfiguration(t, filepath.Join(home, "lippycat.yaml"), "chosen: unrelated\n")
			found := false
			for _, candidate := range []string{".config/lippycat/config.yaml", ".config/lippycat.yaml", ".lippycat.yaml"} {
				if candidate == first {
					found = true
				}
				if found {
					writeConfiguration(t, filepath.Join(home, candidate), "chosen: "+candidate+"\nonly_"+filepath.Base(filepath.Dir(candidate))+": true\n")
				}
			}
			v := viper.New()
			v.SetDefault("default_value", 200)
			require.NoError(t, loadConfigFileFromHome(v, home))
			require.Equal(t, first, v.GetString("chosen"))
			require.Equal(t, 200, v.GetInt("default_value"))
			if first != "" {
				require.Equal(t, filepath.Join(home, first), v.ConfigFileUsed())
			}
			if first == ".config/lippycat/config.yaml" {
				require.False(t, v.IsSet("only_.config"), "lower-priority files must not be merged")
			}
		})
	}
}

func TestSelectedConfigFailureDoesNotFallBack(t *testing.T) {
	for _, kind := range []string{"malformed", "directory", "dangling-symlink", "unreadable"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root can read files regardless of permission bits")
			}
			home := t.TempDir()
			path := filepath.Join(home, ".config", "lippycat", "config.yaml")
			writeConfiguration(t, filepath.Join(home, ".lippycat.yaml"), "fallback: true\n")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
			switch kind {
			case "malformed":
				writeConfiguration(t, path, "broken: [\n")
			case "directory":
				require.NoError(t, os.Mkdir(path, 0700))
			case "dangling-symlink":
				require.NoError(t, os.Symlink(filepath.Join(home, "missing"), path))
			case "unreadable":
				writeConfiguration(t, path, "chosen: true\n")
				require.NoError(t, os.Chmod(path, 0000))
			}
			v := viper.New()
			require.ErrorContains(t, loadConfigFileFromHome(v, home), path)
			require.False(t, v.GetBool("fallback"))
		})
	}
}

func TestExplicitConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeConfiguration(t, filepath.Join(home, ".config", "lippycat", "config.yaml"), "automatic: true\n")
	path := filepath.Join(home, "selected.yaml")
	writeConfiguration(t, path, "selected: true\n")
	v := viper.New()
	require.NoError(t, LoadConfigFile(v, path))
	require.True(t, v.GetBool("selected"))
	require.False(t, v.GetBool("automatic"))
	require.Equal(t, path, v.ConfigFileUsed())

	for _, invalid := range []string{"missing.yaml", "malformed.yaml"} {
		t.Run(invalid, func(t *testing.T) {
			path := filepath.Join(home, invalid)
			if invalid == "malformed.yaml" {
				writeConfiguration(t, path, "broken: [\n")
			}
			v := viper.New()
			require.ErrorContains(t, LoadConfigFile(v, path), path)
			require.False(t, v.GetBool("automatic"))
		})
	}
}

func TestEffectiveUserHome(t *testing.T) {
	t.Setenv("HOME", "/caller-home")
	t.Setenv("SUDO_USER", "caller")
	for _, uid := range []int{0, 1000} {
		home, err := effectiveUserHome(uid, func(id string) (*user.User, error) {
			if uid == 0 {
				require.Equal(t, "0", id)
				return &user.User{HomeDir: "/root"}, nil
			}
			require.Equal(t, "1000", id)
			return &user.User{HomeDir: "/effective-home"}, nil
		})
		require.NoError(t, err)
		if uid == 0 {
			require.Equal(t, "/root", home)
		} else {
			require.Equal(t, "/effective-home", home)
		}
	}
	_, err := effectiveUserHome(12, func(string) (*user.User, error) { return nil, errors.New("lookup failed") })
	require.ErrorContains(t, err, "effective user 12")
	for _, home := range []string{"", "relative"} {
		_, err := effectiveUserHome(12, func(string) (*user.User, error) { return &user.User{HomeDir: home}, nil })
		require.ErrorContains(t, err, "absolute home")
	}
}

func TestInstallConfigLoaderPreservesCommandHooks(t *testing.T) {
	for _, hook := range []string{"inherited-root", "parent", "child", "legacy-parent"} {
		t.Run(hook, func(t *testing.T) {
			root := &cobra.Command{Use: "root", SilenceUsage: true, SilenceErrors: true}
			parent := &cobra.Command{Use: "parent"}
			child := &cobra.Command{Use: "child"}
			root.AddCommand(parent)
			parent.AddCommand(child)
			loaded, validated, ran := 0, 0, 0
			validate := func(*cobra.Command, []string) error {
				require.Equal(t, 1, loaded, "configuration must precede existing validation")
				validated++
				return nil
			}
			switch hook {
			case "inherited-root":
				root.PersistentPreRunE = validate
			case "parent":
				parent.PersistentPreRunE = validate
			case "child":
				parent.PersistentPreRunE = func(*cobra.Command, []string) error { t.Fatal("overridden parent hook executed"); return nil }
				child.PersistentPreRunE = validate
			case "legacy-parent":
				parent.PersistentPreRun = func(cmd *cobra.Command, args []string) { require.NoError(t, validate(cmd, args)) }
			}
			child.RunE = func(*cobra.Command, []string) error { ran++; return nil }
			InstallConfigLoader(root, func() error { loaded++; return nil })
			root.SetArgs([]string{"parent", "child"})
			require.NoError(t, root.Execute())
			require.Equal(t, 1, loaded)
			require.Equal(t, 1, validated)
			require.Equal(t, 1, ran)
		})
	}
}

func TestInstallConfigLoaderStopsBeforeSideEffects(t *testing.T) {
	root := &cobra.Command{Use: "root", SilenceUsage: true, SilenceErrors: true}
	child := &cobra.Command{Use: "child", PersistentPreRunE: func(*cobra.Command, []string) error {
		t.Fatal("validation must not run after configuration failure")
		return nil
	}, Run: func(*cobra.Command, []string) { t.Fatal("command must not run after configuration failure") }}
	root.AddCommand(child)
	want := errors.New("selected file failed")
	InstallConfigLoader(root, func() error { return want })
	root.SetArgs([]string{"child"})
	require.ErrorIs(t, root.Execute(), want)
}
