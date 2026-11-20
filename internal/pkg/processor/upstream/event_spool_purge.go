package upstream

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// EventSpoolRootPurgeConfig identifies an existing upstream event destination.
// Administration never initializes a root or changes its destination binding.
type EventSpoolRootPurgeConfig struct {
	Directory      string
	Destination    eventdest.Binding
	MaxRecordBytes uint64
}

// EventSpoolRootPurgeResult reports the last known committed root access state
// and children whose purge completed without error. An error can follow a
// committed child mutation; callers must preserve the complete root for retry.
type EventSpoolRootPurgeResult struct {
	DestinationAccess        destinationaccess.State
	DestinationAccessPending bool
	ChildrenPurged           uint64
}

type administrativeEventChild struct {
	spool    *eventspool.Spool
	policy   eventspool.SessionPolicy
	boundary eventspool.CompletionSnapshot
	nodePath string
	nodeDir  *securestore.Dir
	path     string
	dir      *securestore.Dir
}

// PurgeEventSpoolRoot exclusively owns the existing root and every child before
// blocking the destination and retiring each child's payload into exact losses.
// Root publication precedes child mutation. This is deliberately not atomic
// across directories: cancellation or failure leaves the root blocked, with
// completed child transactions intact and remaining custody available for retry.
func PurgeEventSpoolRoot(ctx context.Context, config EventSpoolRootPurgeConfig) (EventSpoolRootPurgeResult, error) {
	return purgeEventSpoolRoot(ctx, config, func(child administrativeEventChild) error {
		return child.spool.PurgeForPolicy(child.policy, child.boundary.Status.DestinationAccess, child.boundary.LastBatchSequence)
	})
}

func purgeEventSpoolRoot(ctx context.Context, config EventSpoolRootPurgeConfig, purge func(administrativeEventChild) error) (result EventSpoolRootPurgeResult, resultErr error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if config.Directory == "" {
		return result, errors.New("purge upstream event spool: existing root directory is required")
	}
	if err := config.Destination.Validate(); err != nil {
		return result, fmt.Errorf("purge upstream event spool: %w", err)
	}
	if config.MaxRecordBytes > eventspool.MaxRecordPayloadBytes {
		return result, errors.New("purge upstream event spool: maximum record payload exceeds transport-compatible limit")
	}
	owner, err := openAdministrativeDestinationOwner(config.Directory, config.Destination)
	if err != nil {
		return result, err
	}
	defer func() {
		state := owner.Status()
		result.DestinationAccess = state.DestinationAccess
		result.DestinationAccessPending = state.DestinationAccessPending || state.DurabilityUncertain
		resultErr = errors.Join(resultErr, owner.Close())
	}()
	children, directories, err := openAdministrativeEventChildren(ctx, owner, config)
	defer func() {
		for i := len(children) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, children[i].spool.Close())
		}
		for i := len(directories) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, directories[i].Close())
		}
	}()
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := owner.BlockDestination(destinationaccess.ReasonOperatorBlock); err != nil {
		return result, err
	}
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := owner.WithCustodyMutation(func() error {
			if err := child.checkPaths(); err != nil {
				return err
			}
			return purge(child)
		}); err != nil {
			return result, fmt.Errorf("purge upstream event producer: %w", err)
		}
		result.ChildrenPurged++
	}
	return result, nil
}

// Unlike prepareDestinationOwner, this path neither creates directories/locks
// nor confirms recovery by republishing metadata before explicit administration.
func openAdministrativeDestinationOwner(path string, binding eventdest.Binding) (_ *destinationOwner, resultErr error) {
	dir, err := securestore.OpenDir(path)
	if err != nil {
		return nil, err
	}
	owner := &destinationOwner{path: path, dir: dir, binding: binding, access: destinationaccess.Default(), changed: make(chan struct{}), replace: dir.Replace}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, owner.Close())
		}
	}()
	if _, present, err := owner.readCheckpoint(); err != nil {
		return nil, err
	} else if !present {
		return nil, errors.New("purge upstream event spool: initialized destination checkpoint is required")
	}
	info, err := os.Lstat(filepath.Join(path, destinationLockName(destinationAccessCheckpointName)))
	if err != nil {
		return nil, fmt.Errorf("purge upstream event spool: existing root ownership sidecar is required: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("purge upstream event spool: root ownership sidecar must be a regular file")
	}
	owner.lock, err = dir.Lock(destinationAccessCheckpointName)
	if err != nil {
		return nil, err
	}
	if _, present, err := owner.readCheckpoint(); err != nil {
		return nil, err
	} else if !present {
		return nil, errors.New("purge upstream event spool: destination checkpoint disappeared")
	}
	owner.initialized = true
	return owner, nil
}

func (child administrativeEventChild) checkPaths() error {
	for _, directory := range []struct {
		dir  *securestore.Dir
		path string
	}{{child.nodeDir, child.nodePath}, {child.dir, child.path}} {
		same, err := directory.dir.SameDirectoryPath(directory.path)
		if err != nil {
			return err
		}
		if !same {
			return errors.New("purge upstream event spool: owned producer directory path changed")
		}
	}
	return nil
}

func openAdministrativeEventChildren(ctx context.Context, owner *destinationOwner, config EventSpoolRootPurgeConfig) (children []administrativeEventChild, directories []*securestore.Dir, resultErr error) {
	// Walk through the anchored root; OpenDir validates every path component,
	// private directory ownership and the absence of symbolic links.
	resultErr = owner.dir.WalkEntries(func(node string) error {
		if !destinationRouteDirectory(node) {
			// The root owner has already validated these reserved entries.
			return nil
		}
		nodePath := filepath.Join(config.Directory, node)
		nodeDir, err := securestore.OpenDir(nodePath)
		if err != nil {
			return err
		}
		directories = append(directories, nodeDir)
		err = nodeDir.WalkEntries(func(session string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !destinationRouteDirectory(session) {
				return errors.New("purge upstream event spool: producer directory must have its canonical identity hash")
			}
			if err := owner.CheckOwnership(); err != nil {
				return err
			}
			childPath := filepath.Join(nodePath, session)
			childDir, err := securestore.OpenDir(childPath)
			if err != nil {
				return err
			}
			directories = append(directories, childDir)
			spool, err := eventspool.OpenForAdministration(eventspool.Config{Directory: childPath, DestinationID: config.Destination.DestinationID, AuthoritySPKIFingerprint: config.Destination.AuthoritySPKIFingerprint, MaxRecordBytes: config.MaxRecordBytes}, func(policy eventspool.SessionPolicy) error {
				if identityPathPart(policy.SourceNodeID) != node || identityPathPart(policy.ProducerSessionID) != session {
					return errors.New("purge upstream event spool: producer directory does not match its bound identity")
				}
				return nil
			})
			if err != nil {
				return err
			}
			policy, present := spool.SessionPolicy()
			boundary := spool.CompletionSnapshot()
			if !present || policy.Version != 2 || identityPathPart(policy.SourceNodeID) != node || identityPathPart(policy.ProducerSessionID) != session || boundary.SourceNodeID != policy.SourceNodeID || boundary.ProducerSessionID != policy.ProducerSessionID {
				return errors.Join(errors.New("purge upstream event spool: producer directory does not match its bound identity"), spool.Close())
			}
			child := administrativeEventChild{spool: spool, policy: policy, boundary: boundary, nodePath: nodePath, nodeDir: nodeDir, path: childPath, dir: childDir}
			if err := child.checkPaths(); err != nil {
				return errors.Join(err, spool.Close())
			}
			children = append(children, child)
			return nil
		})
		return err
	})
	if resultErr == nil {
		resultErr = owner.CheckOwnership()
	}
	return children, directories, resultErr
}
