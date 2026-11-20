# Remove resources

`lc rm filter` removes remote processor filters. `lc rm packet-spool` and
`lc rm event-spool` purge retained sender payload offline. They do not delete the
spool directory or reset its identity and sequence history.

## Offline spool purge

Stop the hunter, processor or tap and wait for all its workers to finish before
running a purge. The command takes exclusive storage ownership and refuses a
busy, missing, uninitialized, unbound or incompatible store. It does not initialize
or migrate storage. Supply the original logical destination and protection/key
configuration; changing an endpoint or selecting a new destination is not a way
to discard old custody.

Each purge commits a fresh `operator_block` generation and exact loss
coverage before retiring and deleting retained payload. Existing loss reports,
confirmations, identities, sequence and ACK frontiers, directories and encryption
keys remain intact. Even an empty purge creates a fresh block, fencing older
enable attempts. Purge never acknowledges delivery or enables a destination.

If publication fails, payload remains under the last known custody metadata and
local admission stays closed. Uncertain durability requires reopening the same
store to resolve the visible complete state; no payload is deleted while that
publication is uncertain. A committed purge can report a later cleanup failure:
the loss coverage and block are already durable, and cleanup can be retried.
Preserve the directory and follow the reported error rather than deleting files.
Insufficient loss metadata capacity leaves retained payload intact.

Restarting with the original destination binding permits normal authentication,
valid receipts and pending loss delivery while blocked. Payload production and
delivery require a separate explicit authenticated same-destination enable.
Removing payload files is not a secure erase guarantee; metadata and exact loss
reports remain until normal receipt settlement, and encryption keys are retained.

### Raw packet spool

```bash
lc rm packet-spool --dir /var/lib/lippycat/raw \
  --source-id edge-01 --destination-id central-domain \
  --ack-scope central --protection private
```

For encrypted storage, add the same active and required prior key references:

```bash
lc rm packet-spool --dir /var/lib/lippycat/raw \
  --source-id edge-01 --destination-id central-domain \
  --ack-scope central --protection encrypted \
  --key-id raw-current --key-file /etc/lippycat/keys/raw-current \
  --read-key raw-previous=/etc/lippycat/keys/raw-previous
```

| Flag                 | Default    | Meaning                                             |
| -------------------- | ---------- | --------------------------------------------------- |
| `--dir`              | Required   | Existing raw sender spool directory.                |
| `--source-id`        | Required   | Original hunter/source ID.                          |
| `--destination-id`   | Required   | Original logical receipt destination.               |
| `--ack-scope`        | `receiver` | Original `receiver` or `central` receipt scope.     |
| `--protection`       | Required   | Original `private` or `encrypted` mode.             |
| `--key-id`           | Empty      | Active key ID; required for encrypted storage.      |
| `--key-file`         | Empty      | Private file containing the active raw 32-byte key. |
| `--read-key`         | Empty      | Repeatable prior `id=path` key reference.           |
| `--max-bytes`        | `0`        | Retained-byte validation bound; `0` is unlimited.   |
| `--max-record-bytes` | `4194304`  | Per-record payload validation limit.                |
| `--max-read-bytes`   | `0`        | Read bound; `0` selects the store default.          |
| `--max-records`      | `4096`     | Retained-record validation limit.                   |
| `--max-loss-ranges`  | `4096`     | Exact loss metadata limit.                          |

Match the original configured storage limits, especially when they exceed these
defaults. Purge disables age expiry during administrative open, so records are
accounted as deliberately purged rather than expired. There is no `--max-age`
option. Existing loss reasons and confirmations are preserved.

### Event spool

For a hunter's bound event spool:

```bash
lc rm event-spool --dir /var/lib/lippycat/events \
  --source-id edge-01 --destination-id central-domain \
  --trusted-cert /etc/lippycat/central.crt
```

For the complete processor or tap upstream event root:

```bash
lc rm event-spool --upstream-root --dir /var/lib/lippycat/upstream-events \
  --destination-id central-domain --trusted-cert /etc/lippycat/central.crt
```

| Flag                 | Default                     | Meaning                                                                           |
| -------------------- | --------------------------- | --------------------------------------------------------------------------------- |
| `--dir`              | Required                    | Existing hunter event spool or complete upstream root.                            |
| `--source-id`        | Required for a hunter spool | Original source ID; invalid with `--upstream-root`.                               |
| `--destination-id`   | Required                    | Original logical event destination.                                               |
| `--trusted-cert`     | Required                    | Single PEM certificate whose SPKI fingerprint matches the retained authority pin. |
| `--max-record-bytes` | `0`                         | Record validation limit; `0` selects the store maximum.                           |
| `--upstream-root`    | `false`                     | Purge every producer session under an initialized processor/tap root.             |

Use `--upstream-root` for processor/tap storage: direct access to an individual
child is refused. Root mode acquires the existing root and all children before
blocking the shared destination. Each child purge is a separate transaction; a
partial failure leaves the shared root blocked for inspection and retry. The
root, guard, child directories and historical binding remain in place.

See [hunter destination access](../hunt/README.md#raw-packet-destination-access)
and [processor failover](../../docs/PROCESSOR_FAILOVER.md) for authenticated
re-enable behavior. For remote filter removal, see
[filter administration](../../docs/manual/src/part4-administration/cli-admin.md).
