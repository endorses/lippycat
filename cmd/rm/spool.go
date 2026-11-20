//go:build cli || all

package rm

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/cobra"
)

func newPacketSpoolPurgeCommand() *cobra.Command {
	var config packetspool.Config
	var keyID, keyFile string
	var readKeys []string
	command := &cobra.Command{
		Use: "packet-spool", Short: "Purge retained raw payload in an offline sender spool",
		Long: "Purge retained raw packet payload after stopping and joining its owner. Commit exact loss coverage and a fresh destination block before deletion. Keep the directory, identity, keys and loss metadata; this does not acknowledge receiver custody or enable delivery.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (result error) {
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			var err error
			config, err = config.ValidateResources()
			if err != nil {
				return err
			}
			config.Keys, err = packetAdministrationKeys(config.Protection, keyID, keyFile, readKeys)
			if err != nil {
				return err
			}
			spool, err := packetspool.OpenForAdministration(config)
			if err != nil {
				return fmt.Errorf("open packet spool for purge: %w", err)
			}
			defer func() { result = errors.Join(result, spool.Close()) }()
			before := spool.Status()
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := spool.PurgeForIdentity(before.Identity, before.DestinationAccess, before.LastSequence); err != nil {
				return fmt.Errorf("purge packet spool: %w", err)
			}
			if err := spool.Close(); err != nil {
				return fmt.Errorf("close purged packet spool: %w", err)
			}
			cmd.Printf("Purged %d retained packet records; destination is blocked and exact loss coverage remains in %s\n", before.PendingRecords, config.Directory)
			return nil
		},
	}
	flags := command.Flags()
	flags.StringVar(&config.Directory, "dir", "", "Existing sender spool directory (required)")
	flags.StringVar(&config.SourceID, "source-id", "", "Original capture source ID (required)")
	flags.StringVar(&config.DestinationID, "destination-id", "", "Original logical receipt destination (required)")
	flags.StringVar(&config.AckScope, "ack-scope", packetspool.Receiver, "Original receipt scope: receiver or central")
	flags.StringVar(&config.Protection, "protection", "", "Original at-rest protection: private or encrypted (required)")
	flags.StringVar(&keyID, "key-id", "", "Active encryption key ID")
	flags.StringVar(&keyFile, "key-file", "", "Private file containing the active encryption key")
	flags.StringArrayVar(&readKeys, "read-key", nil, "Prior encryption read key, id=path (repeatable)")
	cmdutil.RegisterUint64CountFlag(flags, &config.MaxBytes, cmdutil.Uint64Setting{Key: "max-bytes", Flag: "max-bytes"}, "", "Original logical byte bound (0 disables this limit)")
	cmdutil.RegisterUint64CountFlag(flags, &config.MaxRecordBytes, cmdutil.Uint64Setting{Key: "max-record-bytes", Flag: "max-record-bytes", Default: 4 << 20}, "", "Maximum original encoded raw batch bytes")
	cmdutil.RegisterUint64CountFlag(flags, &config.MaxReadBytes, cmdutil.Uint64Setting{Key: "max-read-bytes", Flag: "max-read-bytes"}, "", "Original retrieval byte bound (0 selects its existing default)")
	cmdutil.RegisterCountFlag(flags, &config.MaxRecords, cmdutil.CountSetting{Key: "max-records", Flag: "max-records", Default: 4096}, "", "Maximum original record metadata entries")
	cmdutil.RegisterCountFlag(flags, &config.MaxLossRanges, cmdutil.CountSetting{Key: "max-loss-ranges", Flag: "max-loss-ranges", Default: 4096}, "", "Maximum exact retained loss ranges")
	requireSpoolFlags(command, "dir", "source-id", "destination-id", "protection")
	return command
}

func packetAdministrationKeys(protection, keyID, keyFile string, readKeys []string) (*securestore.Keyring, error) {
	if protection == packetspool.Private {
		if keyID != "" || keyFile != "" || len(readKeys) != 0 {
			return nil, errors.New("private protection forbids encryption keys")
		}
		return nil, nil
	}
	if protection != packetspool.Encrypted {
		return nil, errors.New("packet spool protection must explicitly be private or encrypted")
	}
	keys := securestore.KeyConfig{Active: securestore.KeyRef{ID: keyID, File: keyFile}}
	for _, value := range readKeys {
		ref, err := securestore.ParseReadKey(value)
		if err != nil {
			return nil, err
		}
		keys.Prior = append(keys.Prior, ref)
	}
	return securestore.LoadKeyring(keys)
}

func newEventSpoolPurgeCommand() *cobra.Command {
	var config eventspool.Config
	var source, certificate string
	var upstreamRoot bool
	command := &cobra.Command{
		Use: "event-spool", Short: "Purge retained event payload in an offline bound spool or upstream root",
		Long: "Purge retained event payload after stopping and joining its owner. Commit exact loss coverage and a fresh destination block before deletion. Use --upstream-root for a complete processor/tap upstream root; each child commits independently, and any partial failure leaves the root blocked. Keep all directory and custody metadata.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (result error) {
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if upstreamRoot && source != "" || !upstreamRoot && source == "" {
				return errors.New("event spool purge requires --source-id for a single spool and forbids it with --upstream-root")
			}
			binding, err := eventdest.LoadBinding(config.DestinationID, certificate)
			if err != nil {
				return err
			}
			config.AuthoritySPKIFingerprint = binding.AuthoritySPKIFingerprint
			if upstreamRoot {
				out, err := upstream.PurgeEventSpoolRoot(cmd.Context(), upstream.EventSpoolRootPurgeConfig{Directory: config.Directory, Destination: binding, MaxRecordBytes: config.MaxRecordBytes})
				if err != nil {
					return fmt.Errorf("purge upstream event root (%d children completed): %w", out.ChildrenPurged, err)
				}
				cmd.Printf("Purged %d event producer spools; destination is blocked and exact loss coverage remains in %s\n", out.ChildrenPurged, config.Directory)
				return nil
			}
			if err := refuseUpstreamEventChild(config.Directory); err != nil {
				return err
			}
			spool, err := eventspool.OpenForAdministration(config, func(policy eventspool.SessionPolicy) error {
				if policy.SourceNodeID != source {
					return errors.New("event spool source identity differs from --source-id")
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("open event spool for purge: %w", err)
			}
			defer func() { result = errors.Join(result, spool.Close()) }()
			policy, present := spool.SessionPolicy()
			if !present || policy.SourceNodeID != source {
				return errors.New("event spool source identity differs from --source-id")
			}
			before := spool.CompletionSnapshot()
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := refuseUpstreamEventChild(config.Directory); err != nil {
				return err
			}
			if err := spool.PurgeForPolicy(policy, before.Status.DestinationAccess, before.LastBatchSequence); err != nil {
				return fmt.Errorf("purge event spool: %w", err)
			}
			if err := spool.Close(); err != nil {
				return fmt.Errorf("close purged event spool: %w", err)
			}
			cmd.Printf("Purged %d retained event records; destination is blocked and exact loss coverage remains in %s\n", before.Status.PendingRecords, config.Directory)
			return nil
		},
	}
	flags := command.Flags()
	flags.StringVar(&config.Directory, "dir", "", "Existing bound spool or upstream root directory (required)")
	flags.StringVar(&source, "source-id", "", "Original source ID (required for a single hunter spool)")
	flags.StringVar(&config.DestinationID, "destination-id", "", "Original logical event receiver (required)")
	flags.StringVar(&certificate, "trusted-cert", "", "Single PEM certificate pinning the original receiver key (required)")
	flags.BoolVar(&upstreamRoot, "upstream-root", false, "Purge every bound producer in a stopped processor/tap upstream root")
	cmdutil.RegisterUint64CountFlag(flags, &config.MaxRecordBytes, cmdutil.Uint64Setting{Key: "max-record-bytes", Flag: "max-record-bytes"}, "", "Original record byte bound (0 selects the existing default)")
	requireSpoolFlags(command, "dir", "destination-id", "trusted-cert")
	return command
}

// Root ownership covers every producer below it. A direct child command must
// never bypass that lock, including when authority files are incomplete.
func refuseUpstreamEventChild(directory string) error {
	abs, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	sidecar := fmt.Sprintf(".securestore-lock-%x", sha256.Sum256([]byte("destination-access.json")))
	for current := abs; ; current = filepath.Dir(current) {
		for _, name := range []string{"destination-access.json", "!destination-access-format", sidecar} {
			if _, err := os.Lstat(filepath.Join(current, name)); err == nil {
				return errors.New("event spool belongs to an upstream root; use --upstream-root with the root directory")
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("inspect upstream event owner: %w", err)
			}
		}
		if parent := filepath.Dir(current); parent == current {
			return nil
		}
	}
}

func requireSpoolFlags(command *cobra.Command, names ...string) {
	for _, name := range names {
		if err := command.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
}

func init() { RmCmd.AddCommand(newPacketSpoolPurgeCommand(), newEventSpoolPurgeCommand()) }
