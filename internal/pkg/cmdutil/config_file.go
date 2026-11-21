package cmdutil

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// LoadConfigFile loads exactly one configuration file. An explicit path is
// exclusive. Otherwise, the first existing supported path in the effective
// user's home is selected; errors for that file never trigger a fallback.
// An absent automatic configuration is valid and leaves defaults intact.
func LoadConfigFile(v *viper.Viper, explicitPath string) error {
	if explicitPath != "" {
		return readConfigFile(v, explicitPath)
	}

	home, err := effectiveUserHome(os.Geteuid(), user.LookupId)
	if err != nil {
		return err
	}
	return loadConfigFileFromHome(v, home)
}

func effectiveUserHome(uid int, lookup func(string) (*user.User, error)) (string, error) {
	account, err := lookup(strconv.Itoa(uid))
	if err != nil {
		return "", fmt.Errorf("look up effective user %d for configuration: %w", uid, err)
	}
	if account.HomeDir == "" || !filepath.IsAbs(account.HomeDir) {
		return "", fmt.Errorf("effective user %d has no absolute home directory", uid)
	}
	return account.HomeDir, nil
}

func loadConfigFileFromHome(v *viper.Viper, home string) error {
	for _, path := range []string{
		filepath.Join(home, ".config", "lippycat", "config.yaml"),
		filepath.Join(home, ".config", "lippycat.yaml"),
		filepath.Join(home, ".lippycat.yaml"),
	} {
		// Lstat selects even a dangling symlink, so a broken selected file
		// produces an error instead of silently using a lower-priority file.
		if _, err := os.Lstat(path); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("inspect configuration file %q: %w", path, err)
		}
		return readConfigFile(v, path)
	}
	return nil
}

func readConfigFile(v *viper.Viper, path string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration file %q: %w", path, err)
	}
	// The unbound view retains explicit null presence in AllKeys, whereas the
	// runtime view can mask null behind flags/defaults. Decode the same bytes
	// for both so a replaced file cannot change the validated source midway.
	source := viper.New()
	source.SetConfigFile(path)
	if err := source.ReadConfig(bytes.NewReader(contents)); err != nil {
		return fmt.Errorf("read configuration file %q: %w", path, err)
	}
	domainKeys, err := interfaceDomainKeyShapes(contents, path)
	if err != nil {
		return fmt.Errorf("read configuration file %q: %w", path, err)
	}
	aliases, err := hunterFileAliases(source)
	if err != nil {
		return fmt.Errorf("read configuration file %q: %w", path, err)
	}
	// Merge only the validated file layer. Set would outrank explicit flags and
	// environment, and comparing the bound runtime view would mix priorities.
	if err := source.MergeConfigMap(cloneFileAliasValue(aliases).(map[string]any)); err != nil {
		return fmt.Errorf("normalize selected configuration aliases: %w", err)
	}
	// Retain only these temporary source-map references across replacement so
	// address reuse cannot confuse a newly loaded map with a preexisting override.
	// An effective map surviving the read is not the selected file map, even when
	// its values happen to equal Viper's coerced file representation.
	priorDomainMaps := make(map[string]any, len(domainKeys))
	for key := range domainKeys {
		priorDomainMaps[key] = v.Get(key)
	}
	v.SetConfigFile(path)
	if err := v.ReadConfig(bytes.NewReader(contents)); err != nil {
		return fmt.Errorf("read configuration file %q: %w", path, err)
	}
	if err := v.MergeConfigMap(cloneFileAliasValue(aliases).(map[string]any)); err != nil {
		return fmt.Errorf("normalize configuration aliases: %w", err)
	}
	selectedDomainKeys := make(map[string]uintptr, len(domainKeys))
	for key := range domainKeys {
		current := interfaceDomainMapIdentity(v.Get(key))
		if current != 0 && current != interfaceDomainMapIdentity(priorDomainMaps[key]) {
			selectedDomainKeys[key] = current
		}
	}
	runtime.KeepAlive(priorDomainMaps)
	rememberSelectedConfigNulls(v, source, path, selectedDomainKeys)
	return nil
}

// InstallConfigLoader runs load before the selected persistent pre-run hook and
// propagates configuration errors through Cobra. Wrapping each existing hook
// preserves Cobra's nearest-parent hook behavior, including command groups that
// define their own validation. Call after registering the command tree.
func InstallConfigLoader(root *cobra.Command, load func() error) {
	var install func(*cobra.Command)
	install = func(command *cobra.Command) {
		if command == root || command.PersistentPreRunE != nil || command.PersistentPreRun != nil {
			runE, run := command.PersistentPreRunE, command.PersistentPreRun
			command.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
				if err := load(); err != nil {
					return err
				}
				if runE != nil {
					return runE(cmd, args)
				}
				if run != nil {
					run(cmd, args)
				}
				return nil
			}
		}
		for _, child := range command.Commands() {
			install(child)
		}
	}
	install(root)
}
