# Lawful Interception {#lawful-interception}

lippycat implements ETSI-standard lawful interception (LI) interfaces, allowing authorized interception of communications when deployed as part of a lawful interception infrastructure. This chapter covers the architecture, deployment, and operation of LI capabilities for operators who need to integrate lippycat with ADMF (Administration Function) and MDF (Mediation/Delivery Function) systems.

> **Important.** Lawful interception is subject to strict legal requirements in all jurisdictions. Deploying LI capabilities without proper legal authorization is illegal. Ensure that your organization has the necessary legal framework, oversight processes, and audit controls in place before enabling LI features.

## ETSI Interface Overview {#etsi-interface-overview}

lippycat implements three ETSI interfaces defined in TS 103 221-1 and TS 103 221-2:

| Interface | Purpose                             | Protocol       | Specification |
| --------- | ----------------------------------- | -------------- | ------------- |
| **X1**    | Administration (ADMF to NE)         | XML/HTTPS      | TS 103 221-1  |
| **X2**    | IRI delivery (signaling metadata)   | Binary TLV/TLS | TS 103 221-2  |
| **X3**    | CC delivery (communication content) | Binary TLV/TLS | TS 103 221-2  |

The **X1** interface carries administrative commands: the ADMF sends task activation, modification, and deactivation requests to the processor (acting as the Network Element). The **X2** interface delivers Intercept Related Information (IRI), including SIP signaling events. The **X3** interface delivers Content of Communication (CC) -- the actual media payloads such as RTP audio.

### Architecture {#architecture}

{{#figure fig-li-architecture}} shows how the ADMF, lippycat processor, and MDF interact:

<!-- i18n:skip -->

<figure id="fig-li-architecture">

<!-- i18n:skip -->

```mermaid
flowchart TB
    ADMF["ADMF<br/>(Administration)"]

    subgraph NE["lippycat Processor"]
        X1["X1 Server :8443"]
        LIM["LI Manager"]
        ENC["X2/X3 Encoder"]
        DC["Delivery Client"]
        X1 <--> LIM
        LIM --> ENC --> DC
    end

    subgraph Hunters["Hunter Nodes"]
        H1["Hunter 1"]
        H2["Hunter 2"]
    end

    MDF["MDF<br/>(Mediation/Delivery)"]

    ADMF <-->|"X1 (HTTPS/mTLS)"| X1
    LIM -->|"filters"| Hunters
    H1 -->|"matched packets"| LIM
    H2 -->|"matched packets"| LIM
    DC -->|"X2 IRI (TLS)"| MDF
    DC -->|"X3 CC (TLS)"| MDF
```

<figcaption>Lawful interception architecture and ETSI interfaces.</figcaption>

<!-- i18n:skip -->

</figure>

The flow works as follows:

1. The ADMF sends an interception task to the processor via the X1 interface (or the processor queries the ADMF for existing tasks on startup -- see [ADMF State Synchronization](#admf-state-synchronization)).
2. The LI Manager translates the task's target identifiers into capture filters and pushes them to connected hunters.
3. Hunters match packets against those filters at the edge and forward matching traffic to the processor.
4. The processor encodes matched SIP signaling and enabled, authorized protocol metadata as X2 IRI PDUs, and RTP media as X3 CC PDUs.
5. The delivery client sends encoded PDUs to the designated MDF endpoints over TLS.

## Selective IRI policies {#selective-iri-policies}

The X1 v1.23.1 POI capability profile applies task-level IRI policies to SIP and RADIUS X2 generation. Rules run in order; the first matching rule determines delivery, and no match leaves delivery unchanged. Mediation-level policy references are rejected because their HI2/HI3 scope belongs to an MDF. Suppressing IRI preserves the signaling learning needed for authorized X3 media.

The published X1 schema has no adapter for the TS 103 120 IRI objects. Policy provisioning therefore requires the ADMF to use lippycat's documented adapter namespace `urn:lippycat:li:x1:iri-policy:1`. The built-in event criterion is `ETSI / IRIEvents / All`. Optional national event mappings and known POI facts use `--li-iri-policy-profile` on LI-enabled process/tap commands; the JSON profile is validated at startup and remains fixed until restart.

Policy changes revoke queued X2 and X3 from affected old task generations before publishing new authority. Encrypted administrative state version 3 stores the objects; version 2 migrates on the next successful write. After restart, policy-dependent tasks and replay require the complete object graph and task definitions from the same ADMF snapshot. Missing or malformed object lists cannot authorize delivery. Preserve prior encrypted state and keys if rollback to an older binary is required.

Processor status exposes `li_iri_policy` object counts and separate suppression and evaluation-error counters. See the [selective IRI deployment profile](https://github.com/endorses/lippycat/blob/main/docs/LI_IRI_POLICIES.md) for JSON examples, dictionaries, schema validation, and interoperability requirements.

## Build Requirements {#build-requirements}

LI support is controlled by the `li` build tag. Standard builds exclude all LI code through dead code elimination -- no LI types, handlers, or configuration paths exist in non-LI binaries.

Build the processor with LI support:

<!-- i18n:skip -->

```bash
make processor-li
```

Build the complete suite with LI support:

<!-- i18n:skip -->

```bash
make build-li
```

Build tap with LI support for standalone capture and LI delivery:

<!-- i18n:skip -->

```bash
make tap-li
```

Verify that non-LI builds contain no LI code:

<!-- i18n:skip -->

```bash
make verify-no-li
```

Hunters do not need LI support. They perform edge filtering using the same filter infrastructure regardless of whether the filters originate from LI tasks or manual configuration. Only the processor (or tap in standalone mode) needs the `li` build tag because it hosts the X1 server and X2/X3 delivery client.

## Configuration and Deployment {#configuration-and-deployment}

### Enabling LI {#enabling-li}

LI is enabled with the `--li-enabled` flag on the processor or tap. The X1 listen address, server certificate, server key, and ADMF client CA are mandatory; incomplete X1 TLS configuration causes startup to fail. Delivery certificates are also needed for MDF communication.

Initialize or migrate an encrypted managed-filter store before enabling LI.
Administrative persistence, when configured, also requires an initialized encrypted
snapshot with its own independent raw 32-byte key. Plaintext state is never loaded
by the runtime. Follow the
[storage setup and migration guide](https://github.com/endorses/lippycat/blob/main/docs/LI_INTEGRATION.md#encrypted-managed-storage)
with the node stopped. The following example assumes those snapshots already
exist. Empty `--li-state-file` disables administrative persistence where replay
does not require it.

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --tls-cert server.crt --tls-key server.key \
  --li-enabled \
  --filter-file /var/lib/lippycat/filters.enc \
  --filter-store-key-id filters-1 --filter-store-key-file /etc/lippycat/keys/filters.key \
  --li-state-file /var/lib/lippycat/li-state.enc \
  --li-state-key-id state-1 --li-state-key-file /etc/lippycat/keys/li-state.key \
  --li-x1-listen :8443 \
  --li-x1-tls-cert /etc/lippycat/li/x1-server.crt \
  --li-x1-tls-key /etc/lippycat/li/x1-server.key \
  --li-x1-tls-ca /etc/lippycat/li/admf-ca.crt \
  --li-admf-endpoint https://admf.example.com:8443 \
  --li-admf-tls-cert /etc/lippycat/li/x1-client.crt \
  --li-admf-tls-key /etc/lippycat/li/x1-client.key \
  --li-admf-tls-ca /etc/lippycat/li/admf-ca.crt \
  --li-delivery-tls-cert /etc/lippycat/li/delivery.crt \
  --li-delivery-tls-key /etc/lippycat/li/delivery.key \
  --li-delivery-tls-ca /etc/lippycat/li/mdf-ca.crt
```

The same configuration can be expressed in YAML. This is the recommended approach for production deployments:

<!-- i18n:skip -->

```yaml
# /etc/lippycat/config.yaml
processor:
  listen_addr: ":55555"
  tls:
    enabled: true
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"

  filter_file: "/var/lib/lippycat/filters.enc"
  filter_store:
    mode: auto
    key_id: "filters-1"
    key_file: "/etc/lippycat/keys/filters.key"

  li:
    enabled: true
    state_file: "/var/lib/lippycat/li-state.enc"
    state_key_id: "state-1"
    state_key_file: "/etc/lippycat/keys/li-state.key"

    # X1 server — receives task requests from ADMF
    x1_listen_addr: ":8443"
    x1_tls_cert: "/etc/lippycat/li/x1-server.crt"
    x1_tls_key: "/etc/lippycat/li/x1-server.key"
    x1_tls_ca: "/etc/lippycat/li/admf-ca.crt"

    # X1 client — sends notifications to ADMF and queries state
    admf_endpoint: "https://admf.example.com:8443"
    admf_tls_cert: "/etc/lippycat/li/x1-client.crt"
    admf_tls_key: "/etc/lippycat/li/x1-client.key"
    admf_tls_ca: "/etc/lippycat/li/admf-ca.crt"
    admf_keepalive: "30s"

    # ADMF state synchronization
    admf_sync_on_startup: true # Query ADMF for state on startup
    admf_sync_timeout: "30s" # Timeout for startup sync
    admf_reconcile_interval: "5m" # Periodic reconciliation (0 = disabled)

    # X2/X3 delivery — sends intercept data to MDF
    delivery_tls_cert: "/etc/lippycat/li/delivery.crt"
    delivery_tls_key: "/etc/lippycat/li/delivery.key"
    delivery_tls_ca: "/etc/lippycat/li/mdf-ca.crt"
    delivery_tls_pinned_cert:
      - "sha256:A1B2C3D4E5F6..." # Optional: pin MDF certificates
```

### LI Certificate Setup {#li-certificate-setup}

LI interfaces require mutual TLS (mTLS) on all connections. This means the processor must present a client certificate when connecting to the ADMF and MDF, and it must verify the certificates presented by those systems. {{#figure fig-li-certificate-chains}} shows the three separate certificate chains involved:

<!-- i18n:skip -->

<figure id="fig-li-certificate-chains">

<!-- i18n:skip -->

```mermaid
flowchart TB
    subgraph chains["Certificate Chains"]
        direction TB

        subgraph admf_chain["ADMF Chain"]
            ADMF_CA["ADMF CA"]
            ADMF_Cert["ADMF Client Cert"]
            ADMF_CA --> ADMF_Cert
        end

        subgraph li_chain["LI CA Chain (your organization)"]
            LI_CA["LI CA"]
            X1Srv["X1 Server Cert<br/>(processor)"]
            X1Cli["X1 Client Cert<br/>(notifications → ADMF)"]
            Deliv["Delivery Cert<br/>(X2/X3 → MDF)"]
            LI_CA --> X1Srv
            LI_CA --> X1Cli
            LI_CA --> Deliv
        end

        subgraph mdf_chain["MDF Chain"]
            MDF_CA["MDF CA"]
            MDF_Cert["MDF Server Cert"]
            MDF_CA --> MDF_Cert
        end
    end
```

<figcaption>Certificate chains for lawful interception interfaces.</figcaption>

<!-- i18n:skip -->

</figure>

The certificates required on the processor side are:

| Certificate          | Flag                                              | Purpose                                |
| -------------------- | ------------------------------------------------- | -------------------------------------- |
| X1 Server Cert + Key | `--li-x1-tls-cert`, `--li-x1-tls-key`             | Serve the X1 HTTPS endpoint            |
| ADMF CA              | `--li-x1-tls-ca`                                  | Verify ADMF client certificates        |
| X1 Client Cert + Key | `--li-admf-tls-cert`, `--li-admf-tls-key`         | Authenticate to ADMF for notifications |
| ADMF Server CA       | `--li-admf-tls-ca`                                | Verify ADMF server certificate         |
| Delivery Cert + Key  | `--li-delivery-tls-cert`, `--li-delivery-tls-key` | Authenticate to MDF for X2/X3 delivery |
| MDF CA               | `--li-delivery-tls-ca`                            | Verify MDF server certificates         |

All certificates must use RSA 2048+ or ECDSA P-256+ keys with SHA-256 or stronger hashing. The X1 server requires TLS 1.3 and a trusted ADMF client CA; it will not start if its listen address, certificate, key, or client CA is missing. The outbound X1 and X2/X3 interfaces require TLS 1.2 or newer.

For general TLS concepts and certificate generation, refer to [Chapter 13: Security](security.md). The key difference for LI is that you maintain separate CA chains for the ADMF, your organization's LI certificates, and the MDF -- these are typically operated by different entities.

**File permissions.** Private keys must be readable only by the process owner:

<!-- i18n:skip -->

```bash
chmod 600 /etc/lippycat/li/*.key
```

<!-- i18n:skip -->

```bash
chmod 644 /etc/lippycat/li/*.crt
```

<!-- i18n:skip -->

```bash
chmod 700 /etc/lippycat/li/
```

<!-- i18n:skip -->

```bash
chown root:root /etc/lippycat/li/*
```

**Certificate pinning.** For additional assurance on the X2/X3 delivery path, you can pin the MDF server certificate by its SHA-256 fingerprint:

Obtain the fingerprint:

<!-- i18n:skip -->

```bash
openssl x509 -in mdf-server.crt -noout -fingerprint -sha256 | \
  sed 's/://g' | cut -d= -f2
```

Configure pinning with the resulting fingerprint:

<!-- i18n:skip -->

```bash
--li-delivery-tls-pinned-cert sha256:A1B2C3D4E5F6...
```

When pinning is configured, the delivery client will reject any MDF certificate that does not match a pinned fingerprint, even if the certificate is otherwise valid under the configured CA.

## X1 Administration Interface {#x1-administration-interface}

The X1 interface is the control plane between the ADMF and the processor. The ADMF uses it to manage interception tasks and delivery destinations; the processor uses it to send status notifications back to the ADMF.

Successful `CreateDestination`, `ModifyDestination`, `RemoveDestination`, `Ping`, `ActivateTask`, `DeactivateTask`, and `ModifyTask` requests return their concrete response type with exactly one `oK` value of `AcknowledgedAndCompleted`. These acknowledgments confirm synchronous completion. X1 errors remain typed XML responses over HTTP 200. The supported X1 revision window and declared V1.22.1 revision remain unchanged.

### Supported Operations {#supported-operations}

| Operation         | Direction  | Description                                         |
| ----------------- | ---------- | --------------------------------------------------- |
| Ping              | ADMF to NE | Health check                                        |
| CreateDestination | ADMF to NE | Register an MDF endpoint for delivery               |
| ModifyDestination | ADMF to NE | Update an MDF endpoint                              |
| RemoveDestination | ADMF to NE | Remove an MDF endpoint                              |
| ActivateTask      | ADMF to NE | Start an interception task                          |
| ModifyTask        | ADMF to NE | Update task targets, destinations, or delivery type |
| DeactivateTask    | ADMF to NE | Stop an interception task                           |
| GetTaskDetails    | ADMF to NE | Query current task status                           |
| GetAllDetails     | NE to ADMF | Query all tasks, destinations, and NE status        |
| GetAllTaskDetails | NE to ADMF | Query all task details                              |

All requests use XML encoding per ETSI TS 103 221-1. For example, an `ActivateTask` request includes the task identifier (XID), target identifiers, destination IDs, and the delivery type:

<!-- i18n:skip -->

```xml
<activateTaskRequest>
  <x1RequestMessage>
    <admfIdentifier>ADMF-001</admfIdentifier>
    <x1TransactionId>550e8400-e29b-41d4-a716-446655440000</x1TransactionId>
    <messageTimestamp>2025-12-27T10:30:00Z</messageTimestamp>
    <version>v1.13.1</version>
  </x1RequestMessage>
  <taskDetails>
    <xId>a1b2c3d4-e5f6-7890-abcd-ef1234567890</xId>
    <targetIdentifiers>
      <targetIdentifier>
        <sipUri>sip:alicent@example.com</sipUri>
      </targetIdentifier>
    </targetIdentifiers>
    <listOfDIDs>
      <dId>d1e2f3g4-h5i6-7890-jklm-nop123456789</dId>
    </listOfDIDs>
    <deliveryType>X2andX3</deliveryType>
    <implicitDeactivationAllowed>true</implicitDeactivationAllowed>
  </taskDetails>
</activateTaskRequest>
```

### Task Lifecycle {#task-lifecycle}

Tasks progress through the following states:

| State       | Description                                                    |
| ----------- | -------------------------------------------------------------- |
| Pending     | Task received but `StartTime` has not yet been reached         |
| Active      | Actively intercepting matching traffic                         |
| Suspended   | Temporarily paused by the ADMF                                 |
| Deactivated | Explicitly stopped via `DeactivateTask` or implicit expiration |
| Failed      | A fatal error prevented continued interception                 |

`GetTaskDetails` reports the schema-defined provisioning value
`awaitingProvisioning` for pending tasks, `failed` for failed tasks, and
`complete` for active, suspended, and deactivated tasks. No vendor-specific
task-status extension is emitted on X1.

When `implicitDeactivationAllowed` is set to `true`, the processor will automatically deactivate the task when its `EndTime` is reached and notify the ADMF. When set to `false`, only an explicit `DeactivateTask` request or a fatal error can end the task.

Tasks can be modified while active. The following fields are modifiable via `ModifyTask`:

- Target identifiers (adds or removes filter criteria)
- Destination IDs (changes delivery endpoints)
- Delivery type (switches between X2Only, X3Only, X2andX3)
- End time
- Implicit deactivation setting

The XID and StartTime cannot be modified after activation.

#### Idempotent retry and explicit reactivation {#idempotent-retry-and-explicit-reactivation}

Repeating an equivalent `ActivateTask` while a task is active or pending is an
idempotent retry. It does not reinstall filters, advance the activation
generation, or change the scheduled start boundary.

A deactivated task is retained temporarily as a tombstone and cannot resume
automatically. An explicit, authenticated `ActivateTask` can reactivate it only
when the protected interception identity is unchanged: the XID, delivery type,
and canonical set of target type/value pairs must match. Target order and exact
duplicates are insignificant. The new request may replace destination IDs,
mediation start and end times, and lifecycle options, subject to normal current
validation. Suspended and failed tasks remain ineligible for this operation.

Provision every replacement destination before reactivation and verify that
each supports the requested delivery type. On success, the processor preserves
the old deactivation in audit history, advances the activation generation, and
installs only the new filters. On validation or installation failure, the
tombstone remains non-enforcing and unchanged. If the response is lost, use
`GetTaskDetails` before retrying: an identical active/pending request is safe to
repeat; a `deactivated` result requires another explicit activation after the
underlying error is corrected.

### Delivery Types {#delivery-types}

Each task specifies what information to deliver:

| Type    | X2 (IRI) | X3 (CC) | Use Case                                                    |
| ------- | -------- | ------- | ----------------------------------------------------------- |
| X2Only  | Yes      | No      | Signaling metadata only (call records, registration events) |
| X3Only  | No       | Yes     | Content only (media streams)                                |
| X2andX3 | Yes      | Yes     | Both signaling and content (full interception)              |

### ADMF Notifications {#admf-notifications}

The processor sends notifications to the ADMF to report operational status:

| Notification         | Trigger                                    |
| -------------------- | ------------------------------------------ |
| Startup              | Processor started with LI enabled          |
| Shutdown             | Processor shutting down gracefully         |
| KeepAlive            | Periodic heartbeat (configurable interval) |
| TaskProgress         | Task activation progress updates           |
| ErrorReport          | Task execution errors                      |
| DeliveryNotification | X2/X3 delivery issues to MDF               |
| ImplicitDeactivation | Task auto-expired due to EndTime           |

Configure the keepalive interval with `--li-admf-keepalive`:

Send a keepalive every 30 seconds:

<!-- i18n:skip -->

```bash
--li-admf-keepalive 30s
```

Disable keepalives:

<!-- i18n:skip -->

```bash
--li-admf-keepalive 0
```

### ADMF State Synchronization {#admf-state-synchronization}

When `--li-state-file` is configured, lippycat saves task and destination definitions in an encrypted administrative snapshot and restores them at startup. This snapshot is separate from the managed-filter store: encrypting filters does not enable administrative persistence. With the default empty `--li-state-file`, task and destination definitions are held only in memory and must be supplied again by the ADMF after a restart. See [Enabling LI](#enabling-li) for storage setup.

**Persisted state is not authorization.** Restored tasks remain disarmed or unconfirmed until the ADMF confirms current authorization through synchronization or a fresh authenticated X1 activation. Restoring definitions alone cannot resume interception or authorize buffered replay. Runtime TLS configuration and keys come from the current configuration, not the administrative snapshot.

**Startup sync** is enabled by default when an ADMF endpoint is configured. As shown in {{#figure fig-admf-state-synchronization}}, the processor reports its startup and queries the ADMF using the standard `GetAllDetails` operation defined in ETSI TS 103 221-1. The response supplies the tasks and destinations assigned to this network element. The processor reconciles that state with any restored definitions, confirms eligible tasks, and applies current authorization to filtering and delivery. Startup notification and state synchronization run independently; acknowledging the notification does not authorize interception.

<!-- i18n:skip -->

<figure id="fig-admf-state-synchronization">

<!-- i18n:skip -->

```mermaid
sequenceDiagram
    participant P as Processor
    participant A as ADMF
    opt Administrative persistence configured
        P->>P: Restore encrypted tasks and destinations
        Note over P: Restored tasks remain disarmed
    end
    par Startup notification
        P->>A: ReportNEIssue (Startup)
    and Authoritative state synchronization
        P->>A: GetAllDetailsRequest
        A-->>P: GetAllDetailsResponse<br/>(tasks + destinations + NE status)
        Note over P: Reconcile destinations and task definitions
        P->>P: Arm only currently authorized tasks
    end
```

<figcaption>Processor state synchronization with the ADMF.</figcaption>

<!-- i18n:skip -->

</figure>

The sync is designed for graceful degradation:

- **ADMF unreachable:** Each attempt uses the configured timeout (default 30 seconds). The processor continues startup and retries transient failures after 1 second with exponential backoff capped at 30 seconds, independently of periodic reconciliation. Restored tasks remain disarmed until their current authorization is confirmed.
- **ADMF does not support GetAllDetails:** Some minimal ADMF implementations only support pushing state. An `UnsupportedOperation` response marks startup sync as unsupported and stops its retries. Restored task candidates remain disarmed and must be provisioned through authenticated X1 activation.
- **Individual task or destination failures:** Valid entries are applied, while failed entries are reported and keep startup recovery pending. Startup retries continue alongside periodic reconciliation; a failed entry does not prevent valid entries from being processed.

Use `lc show status` to inspect `li_startup_sync` and `li_reconciliation` for recovery progress, failures, and reconciliation results. Confirmation of a restored task does not automatically approve buffered delivery; see [Bounded delivery and restart recovery](#bounded-delivery-and-restart-recovery).

**Configuration flags:**

| Flag                           | Type     | Default | Description                                          |
| ------------------------------ | -------- | ------- | ---------------------------------------------------- |
| `--li-admf-sync-on-startup`    | bool     | `true`  | Query ADMF for state on startup                      |
| `--li-admf-sync-timeout`       | duration | `30s`   | Timeout for the startup sync request                 |
| `--li-admf-reconcile-interval` | duration | `5m`    | Periodic ADMF reconciliation interval (0 = disabled) |

To disable startup sync (for example, in environments where the ADMF always pushes state):

<!-- i18n:skip -->

```bash
--li-admf-sync-on-startup=false
```

**Periodic reconciliation** guards against configuration drift during long uptimes, and is **enabled by default (5m)**. The processor periodically queries the ADMF and reconciles its local state against the response:

- Tasks present in the ADMF but missing locally are activated.
- Tasks present locally but missing from the ADMF are deactivated, and their filters removed. A `DeactivateTask` that never arrives would otherwise leave an intercept running with no authorisation and no expiry.

Deactivating tasks based on absence is deliberately conservative, because wrongly removing a live warrant is as serious as over-collecting. Tasks are not deactivated when:

- the ADMF request fails (an outage never reaches the teardown path);
- task membership cannot be determined reliably because the task list is missing or task identifiers are invalid or duplicated;
- the response contains zero tasks while tasks are active locally — the ADMF recovery procedure answers this way while its tables are rebuilt, so clearing the last task requires an explicit `DeactivateTask`.

A task must also be absent from two consecutive polls before it is removed (`ReconcileOrphanPolls`), which costs one interval of over-collection and removes single-poll flukes. Every automatic deactivation is logged at WARN with the XID.

Task presence is determined from validated identifiers separately from definition validity: a task with an invalid definition but a valid unique identifier still counts as present. That definition failure does not prevent removal of other tasks whose absence is reliably established.

Startup synchronization also reconciles persisted LI filters against current ADMF state. Loading a filter or an administrative snapshot does not establish current authorization; stale LI selectors must not resume interception merely because they survived a restart. Filters not owned by LI are never touched.

Startup reconciliation can remove absent tasks after its first usable response; periodic reconciliation uses the consecutive-poll safeguard above. General orphan-filter cleanup requires successfully applied task and destination definitions. With a partial snapshot, only filters explicitly owned by a rejected task with no active local owner are eligible for cleanup; uncertain orphans are retained.

Reconcile every five minutes (the default):

<!-- i18n:skip -->

```bash
--li-admf-reconcile-interval 5m
```

Disable reconciliation, so drift is never corrected:

<!-- i18n:skip -->

```bash
--li-admf-reconcile-interval 0
```

YAML configuration:

<!-- i18n:skip -->

```yaml
processor:
  li:
    admf_sync_on_startup: true
    admf_sync_timeout: "30s"
    admf_reconcile_interval: "5m" # 0 disables; drift is then never corrected
```

### X1 Error Codes {#x1-error-codes}

When the processor cannot fulfil an X1 request, it returns a structured error:

| Code | Name                     | Description                                                      |
| ---- | ------------------------ | ---------------------------------------------------------------- |
| 100  | GenericError             | General processing error; retained reactivation identity differs |
| 101  | RequestSyntaxError       | Invalid XML in request                                           |
| 300  | XIDAlreadyExists         | A task with this XID is already active                           |
| 301  | XIDNotFound              | No task found for the given XID                                  |
| 302  | DIDAlreadyExists         | A destination with this DID is already registered                |
| 303  | DIDNotFound              | No destination found for the given DID                           |
| 400  | DeliveryNotPossible      | Cannot reach MDF for delivery                                    |
| 401  | TargetNotSupported       | Target identifier type not supported                             |
| 402  | DeliveryTypeNotSupported | Requested delivery type not available                            |

When reactivation changes a protected target or delivery type, code 100 has the
stable description `retained task's interception identity differs` followed by
the XID. This is intentionally distinct from code 300: code 300 continues to
mean a conflicting definition for an active or pending XID. Operators should
investigate a code-100 identity mismatch rather than changing the interception
target under the retained XID.

## X2/X3 Delivery {#x2x3-delivery}

Intercepted data is delivered to MDF endpoints using binary TLV (Type-Length-Value) encoding per ETSI TS 103 221-2.

### Delivery encoding and migration {#li-delivery-encoding-and-migration}

LI-enabled `process`, `tap`, and every tap protocol subcommand accept two independent startup settings. Unknown values fail startup. Explicit CLI flags override environment variables and YAML, and delivery failures never trigger automatic format negotiation or fallback.

| CLI flag                              | Root-level YAML key                 | Values                      | Default     |
| ------------------------------------- | ----------------------------------- | --------------------------- | ----------- |
| `--li-delivery-timestamp-format`      | `li.delivery.timestamp_format`      | `legacy-12`, `etsi-8`       | `legacy-12` |
| `--li-delivery-matched-target-format` | `li.delivery.matched_target_format` | `bare`, `target-identifier` | `bare`      |

Environment overrides are `LIPPYCAT_LI_DELIVERY_TIMESTAMP_FORMAT` and `LIPPYCAT_LI_DELIVERY_MATCHED_TARGET_FORMAT`. These keys are separate from `processor.li` and `tap.li`. This synthetic fragment preserves the existing defaults:

<!-- i18n:skip -->

```yaml
li:
  delivery:
    timestamp_format: legacy-12
    matched_target_format: bare
```

`legacy-12` preserves the existing 12-octet timestamp extension. `etsi-8` writes attribute 9 as unsigned 32-bit seconds and nanoseconds in network byte order. Seconds must be in `0..4294967295`; valid fractions within the final second remain supported. Negative or overflowing seconds fail encoding without truncation, replacement, omission, or fallback. The timestamp reader accepts exactly 8 or 12 octets and rejects nanoseconds at or above `1000000000` in either layout.

`bare` preserves bare single-target SIP X2/RTP X3 values and RADIUS X2 attribute-17 absence. `target-identifier` writes typed, escaped XML contents of the provisioned X1 `TargetIdentifier`, with required namespaces, without an outer `targetIdentifier` wrapper or XML declaration. It applies only to one unambiguous admitted target, including RADIUS X2. Multi-target tasks and legacy username targets without a recoverable X1 type omit optional attribute 17. Other serialization errors fail encoding without a bare-value fallback. Accepted target types, authorization, scope, direction, and correlation remain unchanged.

Release the dual-layout timestamp reader and concrete X1 responses first, followed by the opt-in settings with legacy defaults. Verify receivers accept both timestamp layouts and both target representations before enabling either standard output independently. After verification, these flags can be added to an otherwise complete synthetic deployment command; the same flags work with `tap` and its protocol subcommands:

<!-- i18n:skip -->

```bash
lc process --config /etc/lippycat/example.yaml \
  --li-delivery-timestamp-format etsi-8 \
  --li-delivery-matched-target-format target-identifier
```

Queued and journaled frames keep their original encoded bytes through fan-out, recovery, and authorized replay. A setting change affects newly encoded product only. Receivers must handle mixed legacy and standard traffic, including after rollback: resetting a setting does not rewrite a backlog. Keep legacy receiver support for the full lifetime of older records that remain deliverable; longer compatibility is allowed. Changing either default requires a separate decision and explicit receiver-readiness confirmation. These fixes do not add X1 V1.23.1 or selective IRI policy support.

### Optional SIP call-leg correlation {#sip-call-leg-correlation}

A call can have several SIP legs with different Call-IDs. Optional call-leg correlation
in processor and tap can give those legs one shared X2/X3 Correlation ID, while
preserving packet selection and task authorization. All matching methods are disabled
by default; the MDF owns final CIN interpretation and deduplication.

See [SIP Call-Leg Correlation (LI)](sip-call-leg-correlation.md) for visual examples, the
matching hierarchy, configurable SIP headers, SDP-origin matching, configuration,
limits and restart behavior.

### X2 IRI Delivery {#x2-iri-delivery}

X2 delivers SIP-derived IRI events, enabled protocol metadata, and raw RADIUS
messages. Delivery requires a current authorizing task and an enabled X2
destination; protocol-specific authorization requirements apply.

#### SIP-derived IRI events {#sip-derived-iri-events}

X2 PDUs carry signaling metadata derived from SIP messages:

| IRI Event       | SIP Trigger           | Description                      |
| --------------- | --------------------- | -------------------------------- |
| SessionBegin    | INVITE                | A call has been initiated        |
| SessionAnswer   | 200 OK to INVITE      | The call was answered            |
| SessionEnd      | BYE                   | The call was terminated          |
| SessionAttempt  | CANCEL, 4xx, 5xx, 6xx | A call attempt failed            |
| Registration    | REGISTER              | User registered with the network |
| RegistrationEnd | REGISTER (Expires: 0) | User deregistered                |

Each SIP-derived X2 PDU includes structured attributes: timestamp, source/destination IP and port, SIP Call-ID, From/To headers, and a correlation number that links related events within the same session.

#### RADIUS messages (format 11) {#radius-x2-delivery}

Ordinary `sniff radius`, `hunt radius`, and `tap radius` capture does not require
an LI build or X1 task. In an LI build, raw format-11 X2 delivery is a separate
authorized output and requires a current `X2Only` task whose scope matches the
capture deployment. See [RADIUS capture and POI](radius.md#tap-poi-and-mdf-setup)
for NatParas mappings, scope isolation, correlation state, and MDF setup.

RADIUS uses a dedicated format-11 encoder. Its payload contains the original
validated RADIUS message without Ethernet/IP/UDP encapsulation or trailing
padding. Payload Direction is Unknown, and the eight-byte Correlation ID
identifies an observed exchange rather than a subscriber session. This raw
output is separate from SIP-derived IRI and normalized protocol metadata.

Standalone tap and direct hunt/process deployments are supported. When
forwarding RADIUS packets directly from hunter to processor, use mutual TLS and
upgrade both peers to support authoritative capture-origin identity and filter
snapshots. Relay-origin X2
authorization is not supported. Before production deployment, verify target
mappings against a known subscriber line on the operator's network and agree
format-11, direction, correlation, duplicate, and orphan-handling conventions
with the receiving MDF.

### X3 CC Content {#x3-cc-content}

X3 PDUs carry communication content; X3 is not a structured-log transport:

| Content Type | Description                  |
| ------------ | ---------------------------- |
| RTP Payload  | Voice or video media packets |
| DTMF         | Telephone keypad signals     |

X3 PDUs include RTP-specific attributes (SSRC, sequence number, timestamp, payload type) and a stream ID that correlates back to the X2 session events.

#### Fail-closed call attribution {#fail-closed-call-attribution}

Identity-based X3 selection is inherited only after exact RTP endpoint resolution
proves a single active call. Shared or unknown endpoints do not use a recency
winner and do not combine filters from all candidate calls. The identity match is
suppressed. Direct IP-address and CIDR targets still match the packet endpoints,
so they remain valid even when call ownership is ambiguous.

Finalization closes the X3 path as well as per-call output. Buffered entries for
the finalized call generation are discarded, and later encoding or delivery is
rejected. Closed Call-IDs are retained for one hour by default in a bounded
100,000-entry tombstone registry. Reuse after expiry creates a new generation;
old buffered content cannot cross into it.

### Delivery Performance {#delivery-performance}

The delivery subsystem uses asynchronous queuing with backpressure to handle high throughput:

| Metric                                      | Value                        |
| ------------------------------------------- | ---------------------------- |
| X2 encoding throughput                      | ~500K PDUs/s (~2 us per PDU) |
| X3 encoding throughput                      | ~1M PDUs/s (~1 us per PDU)   |
| Delivery throughput (single destination)    | ~100K PDUs/s                 |
| Delivery throughput (multiple destinations) | ~50K PDUs/s per destination  |

Delivery uses connection pooling, one ordered dispatcher per MDF destination,
batching (default: 100 PDUs per batch), and a bounded queue per destination
(default: 10,000 items). PDUs remain queued while a destination reconnects and
are flushed in FIFO order after recovery. If a sustained outage fills a queue,
the oldest PDU is dropped and recorded in the destination delivery statistics.
Retries provide at-least-once delivery; an ambiguous TCP write can therefore
produce a duplicate at the MDF.

Fan-out to multiple MDF destinations is fail-closed but is not atomic across
destinations. The first destination accepts under the packet's existing task and
call admissions; each later destination rechecks them. If the task or call is
finalized during fan-out, an earlier MDF can receive the PDU while later MDFs
reject it. The rejection is counted in the applicable suppression or buffered-
discard telemetry.
Deployments requiring atomic cross-MDF delivery must coordinate it outside
lippycat and reconcile the per-destination sequence and drop statistics.

`li_delivery.diagnostic_counters` identifies one delivery-client lifetime for enqueue calls, local write completions, terminal drops, retry attempts, dropped bytes, reason counts/bytes and uncertain-write observations. Totals and the epoch survive destination removal and client stop; a new client starts a new lifetime. Enqueue calls and destination copies keep their separate units. Removed queues are not subtracted from client totals, and queue snapshots must not be added to client totals. These diagnostics do not establish receiver acceptance, journal custody or delivery authority.

`li_delivery.destinations[...].diagnostic_counters` independently identifies each delivery queue. Reconnects and retries retain that epoch; removing and recreating a queue changes it. It qualifies queue write/drop/retry outcomes, dropped bytes and reason counts/bytes, X3 expiry and uncertain-write observations. A destination with connection information but no queue has no queue-counter metadata. For both groups, version `1` plus a nonempty `counter_epoch` qualifies measured zero and a false `counters_saturated` marker. Exact `MaxUint64` remains exact; positive overflow clamps the total and sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Queue and in-flight bytes, capacities, reservations, oldest ages, timestamps, connection/keepalive observations and journal state remain separate; saturation cannot change expiry, authorization or resource limits.

`li_delivery.destinations[...].connection_counters` identifies the destination connection-state lifetime for published connection attempts, failures and write errors. It is independent of delivery-client and queue counters. Reconnects and endpoint updates retain this epoch; removing and recreating a destination, or creating a new manager, starts a new lifetime. A destination can expose connection counters without owning a delivery queue. Current connection counts, connection state and errors remain separate observations.

`li_delivery.destinations[...].x2_keepalive.diagnostic_counters` and the corresponding `x3_keepalive` field identify separate interface lifetimes for sent probes, accepted ACKs, timeouts, disconnects and reconnects. Replacing a TLS association retains these totals and epochs. Metadata does not imply probes are enabled; the enabled flag remains configuration. For these connection and keepalive groups, version `1` and a nonempty `counter_epoch` qualify measured zero and a false `counters_saturated` marker. Exact `MaxUint64` remains exact; positive overflow clamps counts and sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Saturation does not suppress replacement-association accounting or change ACK validation, timeout/retry decisions, sequence handling, live connection gauges or delivery authority.

`li_encoding.diagnostic_counters` identifies process-wide encoding and lifecycle outcomes: X2/X3 encoded, error and skipped counts, missing encoders, finalized/stale X3 suppression and buffered X3 discards. `li_iri_policy.diagnostic_counters` independently identifies process-wide suppression and evaluation-error outcomes. Processor and LI-runtime replacement do not reset either group. Status JSON includes the existing policy object/rule gauges alongside its outcomes, but those gauges are not qualified by the counter metadata. Source RTP ownership/inheritance and manager provenance observations remain separate; neither group measures receiver acceptance.

`li_encoding.direction_counters` identifies the current media-direction resolver lifetime for learned media-direction verdicts and unresolved RTP observations. Cached verdicts do not become new resolutions. Clearing calls, expiry and resolver close retain cumulative totals; replacing the resolver starts a fresh epoch without resetting process-wide encoding or policy totals. Tracked-call occupancy, cache/SSRC ownership, TTLs, capacity enforcement and direction decisions remain separate. The resolver’s private capacity-refusal total shares its local diagnostics but adds no new wire scalar.

`li_delivery.x2_journal.diagnostic_counters` and `x3_journal.diagnostic_counters` identify separate successful runtime activations for existing rejection, expiry, revocation and uncertain-persistence observations. These epochs differ from durable journal identity: close retains them, while reopen starts fresh diagnostic totals and reconstructs custody gauges independently. Prepared owners before activation, failed activation and read-only/offline owners remain unqualified. Rejection/expiry/revocation totals clamp on positive overflow; uncertainty occurrences remain bounded by the existing first-fault fence. For these groups and encoding/policy/direction groups, version `1` and a nonempty `counter_epoch` qualify zero and a false `counters_saturated` marker; exact `MaxUint64` stays exact and positive overflow sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Bytes, pending/persisted/held/replay counts and their approved/retained aliases remain exact custody gauges. Diagnostics do not change durable formats, authority, admission limits, sequence/checkpoint state, replay eligibility or fault fencing.

`li_encoding.inherited_counters` identifies one LI manager lifetime for rejected existing inherited filter occurrences. Several filters on one RTP packet can produce several refusals; this is not a unique packet-loss total. Task/filter changes, reconciliation and manager stop retain the epoch and total; a new manager starts a fresh lifetime. Process encoding, resolver and source ownership counters remain independent. Saturation does not grant inherited identity or weaken current-call provenance checks.

`li_startup_sync.diagnostic_counters`, `li_reconciliation.diagnostic_counters` and `li_definitions.diagnostic_counters` identify three further independent LI manager lifetimes. They qualify startup attempts, reconciliation attempts and suppressed warnings, and successful definition repairs respectively. A constructed manager can report qualified zero before any attempt; an empty startup state still means synchronization was not requested. Latest-attempt failures, bounded failure details, truncation counts, orphan-suppression flags and current definition gauges remain separate. Capped totals do not stop retries, change warning deduplication, confirm recovered tasks or alter definition/replay authority. Version `1` and a nonempty epoch qualify zero; exact maximum remains exact, positive overflow sets a sticky lower-bound marker, and missing, empty-epoch or future metadata remains unavailable.

The existing `RADIUS X2 counters` log reports seven private per-Processor callback/PDU outcomes: stale generations, allocation errors, encoding errors, encoded PDUs, queue acceptance, queue errors and skips. With LI enabled, `counter_version`, `counter_epoch` and `counters_saturated` qualify this constructor lifetime; allocator replacement and shutdown retain it. Literal, disabled and non-LI owners remain unqualified. These totals do not count destination copies and overlap with some process-wide encoding outcomes, so do not add the groups together. They add no management scalar and do not change correlation allocation, sequence order, task leases or queue admission.

`li_encoding.source_counters` qualifies the existing native source-attribution fields for unresolved RTP ownership, ambiguous ownership and suppressed identity inheritance. It aliases the same native capture-run epoch and known saturation marker reported by the virtual hunter; it is not another total to add. The shared marker can reflect overflow in other source diagnostics and does not identify attribution overflow specifically. One source snapshot supplies the epoch, marker and three values. Nil, remote receipt and unknown source observations remain unqualified; remote hunter attribution remains per hunter. These overlapping observations are not unique packet loss, and process, resolver and manager epochs cannot qualify them.

The LI manager’s local processing diagnostics independently qualify existing processed inputs, matched observations, lookup errors, rejected activation combinations and stale RADIUS owner references. Generic matched counts retain their input boundary; RADIUS matched counts retain their distinct admitted-task boundary, so several task matches can belong to one input. Task changes, reconciliation and stop retain this constructor lifetime. The existing manager stop log includes version, epoch and saturation metadata. Dormant legacy X2/X3 sent fields have no recording boundary and remain unqualified; neither those zeros nor processing totals establish delivery acceptance.

X1 client diagnostics have a separate constructor lifetime for eight keepalive, task, destination and NE report success/failure outcomes. Each report records its final helper result after internal retries, not every HTTP attempt; direct keepalive calls retain their existing uncounted behavior. X1 server revision classifications and limiter-cache evictions have two further independent lifetimes in their local getters; the legacy limiter tuple remains available. These private diagnostic groups add no management fields. Start/stop, reconnects and cache churn retain owners; replacing an owner starts fresh diagnostics. Checked totals clamp on positive overflow with sticky markers, while health timestamps, retry state, exact cache entries/tokens, TTLs, revision validation and warning deduplication retain their existing behavior.

## Filter Integration {#filter-integration}

When the ADMF activates a task, the LI Manager translates target identifiers into lippycat's internal filter system. This uses the same optimized filter infrastructure described in earlier chapters on hunters ([Chapter 7](../part3-distributed/hunt.md)) and processors ([Chapter 8](../part3-distributed/process.md)).

### Target-to-Filter Mapping {#target-to-filter-mapping}

| LI Target Type | X1 Element      | Example                   | Filter System       | Algorithm                      |
| -------------- | --------------- | ------------------------- | ------------------- | ------------------------------ |
| SIP URI        | `<sipUri>`      | `sip:alicent@example.com` | FILTER_SIP_URI      | Aho-Corasick pattern matching  |
| TEL URI        | `<telUri>`      | `tel:+15551234567`        | FILTER_PHONE_NUMBER | Bloom filter + suffix matching |
| E.164 Number   | `<e164Number>`  | `+15551234567`            | FILTER_PHONE_NUMBER | Bloom filter + suffix matching |
| IPv4 Address   | `<ipv4Address>` | `192.168.1.100`           | FILTER_IP_ADDRESS   | Hash map, O(1) lookup          |
| IPv4 CIDR      | `<ipv4Cidr>`    | `10.0.0.0/8`              | FILTER_IP_ADDRESS   | Radix trie, O(prefix) lookup   |
| IPv6 Address   | `<ipv6Address>` | `2001:db8::1`             | FILTER_IP_ADDRESS   | Hash map, O(1) lookup          |
| IPv6 CIDR      | `<ipv6Cidr>`    | `2001:db8::/32`           | FILTER_IP_ADDRESS   | Radix trie, O(prefix) lookup   |
| NAI            | `<nai>`         | `user@realm.example.com`  | FILTER_SIP_URI      | Aho-Corasick pattern matching  |

### Filter Flow {#filter-flow}

{{#figure fig-li-filter-delivery}} shows the end-to-end path from task activation to PDU delivery:

<!-- i18n:skip -->

<figure id="fig-li-filter-delivery">

<!-- i18n:skip -->

```mermaid
flowchart TD
    A["ADMF activates task via X1"] --> B["LI Manager creates filters<br/>for each target identifier"]
    B --> C["Filters pushed to hunters<br/>via gRPC management stream"]
    C --> D["Hunters match packets<br/>using optimized filter engines"]
    D --> E["Matched packets forwarded<br/>to processor with filter IDs"]
    E --> F["LI Manager correlates<br/>filter ID → XID"]
    F --> G{"Authorized output?"}
    G -->|SIP signaling| H["X2 Encoder<br/>(IRI PDU)"]
    G -->|Normalized protocol metadata| H
    G -->|RTP media| I["X3 Encoder<br/>(CC PDU)"]
    H --> J["Delivery Client → MDF"]
    I --> J
```

<figcaption>Target filtering and authorized X2/X3 delivery.</figcaption>

<!-- i18n:skip -->

</figure>

Each filter created by the LI Manager is assigned an internal ID with the format `li-{xid_prefix}-{index}` (for example, `li-a1b2c3d4-0`). When packets matching these filters arrive at the processor, the LI Manager looks up the corresponding XID and routes SIP IRI, enabled normalized protocol metadata, and communication content through their appropriate delivery paths.

When a task is deactivated, the associated filters are removed from all hunters, and matching stops immediately.

## Operational Considerations {#operational-considerations}

### Network Isolation {#network-isolation}

LI infrastructure should be deployed on a dedicated management network, separate from production traffic and regular monitoring. The X1 endpoint (default port 8443) and X2/X3 delivery connections should not be accessible from general network segments. Use firewall rules to restrict access to authorized ADMF and MDF addresses only.

### Certificate Rotation {#certificate-rotation}

LI certificates should have short validity periods (one year or less) and be rotated before expiration. Monitor certificate expiration as part of your regular operations:

Check whether a certificate expires within 30 days:

<!-- i18n:skip -->

```bash
openssl x509 -in /etc/lippycat/li/x1-server.crt -noout -checkend 2592000
```

To rotate certificates:

1. Generate new certificates (or obtain them from your organizational PKI).
2. Update the processor configuration to reference the new certificate files.
3. Perform a graceful restart of the processor. If `--li-state-file` is configured, saved task and destination definitions are restored, but tasks remain disarmed until current ADMF authorization is confirmed. Otherwise, the ADMF must supply the definitions again. With startup sync enabled, `GetAllDetails` reconciles the state after restart (see [ADMF State Synchronization](#admf-state-synchronization)).
4. Verify connectivity to ADMF and MDF after restart.

For production environments, consider using a Hardware Security Module (HSM) for private key storage and an automated certificate lifecycle management system.

### Audit Logging {#audit-logging}

All LI operations are recorded in the processor's structured logs. Key log fields for LI events include:

| Field             | Description                |
| ----------------- | -------------------------- |
| `xid`             | Task identifier            |
| `did`             | Destination identifier     |
| `filter_id`       | Internal filter identifier |
| `packets_matched` | Count of matched packets   |

These logs should be forwarded to a secure, tamper-evident log management system as part of your organization's LI audit requirements.

### Standalone Mode with Tap {#standalone-mode-with-tap}

For deployments where a separate hunter-processor topology is not needed, the `tap` node can be built with LI support:

<!-- i18n:skip -->

```bash
make tap-li
```

In this configuration, the tap node captures packets locally and delivers X2/X3 PDUs directly to the MDF without gRPC overhead. This is useful for single-interface deployments or lab environments. All LI configuration flags work identically on the tap node.

## Troubleshooting {#troubleshooting}

### X1 Server Not Starting {#x1-server-not-starting}

If the X1 HTTPS server fails to start:

1. Verify the processor was built with `-tags li` (use `make processor-li` or `make build-li`).
2. Check that TLS certificates are valid and not expired.
3. Confirm the CA certificate matches the ADMF client certificates.
4. Ensure the listen port (default 8443) is not already in use.

### X2/X3 Delivery Failures {#x2x3-delivery-failures}

If PDUs are not reaching the MDF:

1. Confirm that the MDF destination was registered via a `CreateDestination` request on X1.
2. Verify network connectivity to the MDF endpoint.
3. Check that the delivery client certificate is signed by a CA the MDF trusts.
4. Monitor the delivery queue depth -- a full queue indicates the MDF cannot keep up or is unreachable.

### RTP attribution and lifecycle signals {#rtp-attribution-and-lifecycle-signals}

Treat increasing media `ambiguous`/`unknown`,
`identity_inheritance_suppressed`, `inherited_provenance_rejected`,
`x3_finalized_or_stale_suppressed`, `x3_buffered_discarded`, and lifecycle tombstone
capacity-eviction counters as security signals. Ambiguity normally points to
shared media endpoints or incomplete SDP visibility. Finalized/stale-generation
rejections normally point to late batches, reorder delay, or Call-ID reuse.
Structured warnings are rate limited and expose only sanitized or hashed
identifiers; compare counter deltas to measure volume.

### Tasks Not Matching Traffic {#tasks-not-matching-traffic}

If an active task produces no intercept data:

1. Verify the task status is `Active` (use `GetTaskDetails` via X1).
2. Check that the target format matches the traffic exactly (for example, a full SIP URI `sip:user@domain` versus just the user part).
3. Confirm that filters have been pushed to hunters (check processor logs for filter push events).
4. Verify that hunters are receiving traffic that matches the target identifiers.

### Debug Logging {#debug-logging}

Enable debug-level logging for detailed LI diagnostics:

<!-- i18n:skip -->

```bash
LOG_LEVEL=debug lc process --li-enabled ...
```

To verify TLS connectivity to the X1 or delivery endpoints manually:

Test the X1 server:

<!-- i18n:skip -->

```bash
openssl s_client -connect localhost:8443 \
  -cert x1-client.crt -key x1-client.key \
  -CAfile li-ca.crt
```

Test delivery to the MDF:

<!-- i18n:skip -->

```bash
openssl s_client -connect mdf.example.com:443 \
  -cert delivery.crt -key delivery.key \
  -CAfile mdf-ca.crt
```

### Bounded delivery and restart recovery {#bounded-delivery-and-restart-recovery}

Processor and tap support independent X2/X3 encoded-byte limits via
`--li-delivery-x2-queue-bytes` and `--li-delivery-x3-queue-bytes`. Both byte and PDU
caps apply per destination and interface, including claimed writes. The optional
`--li-delivery-memory-budget-bytes` reserves capacity across destinations and
requires explicit byte caps. Size budgets as peak encoded bytes/second multiplied
by outage duration, with headroom and sufficient PDU capacity. Recovery bandwidth
must exceed live traffic. Other processor memory needs separate sizing.

`--li-delivery-x3-max-age=5m` expires X3 five minutes after local admission, including
reordering and retries, even while disconnected. The default is no expiry. X2 does
not inherit X3 age. Local write completion does not prove remote receipt.

Encrypted X2 persistence is opt-in through `--li-delivery-x2-spool-dir`, a positive
`--li-delivery-x2-spool-max-bytes` and `--li-delivery-x2-spool-key-file` containing
a private raw 32-byte AES key. X3 is memory-only unless its independent journal
is configured. Enqueue success is admission, not a durability acknowledgement;
a crash can lose not-yet-synced records. Full journals reject new product while
retaining persisted records.

Recovered X2 is held by default and requires explicit identity reconciliation and
authorization through the embedding control-plane API before replay. Reusing an
XID or destination UUID does not authorize old records. The CLI accepts an explicit private replay manifest after ADMF startup reconciliation. `--li-delivery-x2-spool-replay-policy=purge` explicitly removes
recovered records; keep the default `hold` unless discarding them is intended.
`lc show status` reports byte budgets, queue and in-flight bytes, expired product,
reason-labelled dropped bytes, and journal pending, persisted and held counts.
Existing deployments retain their prior limits until new options are configured.

Persistent X3 requires `--li-delivery-x3-spool-dir`, an explicit positive
`--li-delivery-x3-spool-max-bytes`, an independent private raw 32-byte key selected
by `--li-delivery-x3-spool-key-id` and `--li-delivery-x3-spool-key-file`, and a
positive `--li-delivery-x3-max-age`. Encrypted administrative state and ADMF startup
reconciliation are also required. Each store uses its own bounded capacity;
configure memory and disk budgets for both stores and continuing arrivals.

Normal call completion closes new capture for that call incarnation and retains
eligible durable backlog. Task withdrawal, destination replacement, and explicit
revocation block historical delivery. Original admission deadlines never restart
at call completion or process restart. A stopped process cannot delete expired
files; startup checks expiry before replay eligibility.

Recovered X3 defaults to `--li-delivery-x3-spool-replay-policy=hold`; `purge`
durably discards it. Export held identities with
`--li-delivery-x3-spool-export-manifest`, review them, and provide an exact
version-2 approval with `--li-delivery-x3-spool-replay-manifest`. Approval requires
a currently reconciled unchanged task activation and destination, matching state
and journal incarnations, original deadline and content identity. Replay sends
the original encoded bytes and sequence numbers. A local successful write cannot
prove MDF receipt, so an interrupted write can cause duplicate delivery. See the
[historical delivery procedure](../../../LI_INTEGRATION.md#persistent-x3-and-historical-delivery)
for reconciliation, approval, and recovery details.

`lc show status` exposes independent X2 and X3 journal counts, allocated bytes,
limits, expiry/revocation counters, and fixed storage fault codes. Storage commit
uncertainty and transport write uncertainty are distinct outcomes.

Independent PDU caps are available through `--li-delivery-x2-queue-size` and
`--li-delivery-x3-queue-size`; each defaults to zero, inheriting the legacy
`--li-delivery-queue-size` cap. `physical_queue_bytes` counts shared encoded payload
once, while `queue_bytes` counts every destination copy.

### Central task selection and capture-source export {#central-task-selection-and-capture-source-export}

Set root-level `li.task_filter_distribution_scope: local_only` (default `distributed`) on the LI processor or tap to retain task-created identity filters and their derived selectors centrally, including after modification and recovery. The equivalent flag is `--li-task-filter-distribution-scope local_only`. Administrative queries retain their authorized visibility; hunter filters, signed policies and media rules omit private patterns and guessable selector digests.

Central selection exports a separate signed `MEDIA` grant with an opaque reference/revision, issuer, source/domain scope and finite validity. A hunter needs both that grant and the exact current authenticated media rule, including the call incarnation and unambiguous RTP/RTCP endpoints. A grant ID alone, a kernel endpoint hit or an empty filter list does not authorize capture. Media-only grants do not authorize SIP or arbitrary UDP. Initial SIP must arrive through an independently authorized observation path, such as trusted tap-local capture; remote hunters can use `signalling_policy: none` with `media_policy: processor`. LI-owned capture still rejects `signalling_policy: all`.

Grant-bearing signed policies use protocol version 2; ordinary filter policies retain version 1 and historical version-1 evidence remains readable. Upgrade participating peers before enabling grant-based capture. Unsupported peers fail explicitly and never fall back to distributing private patterns. Packets retain the original signed policy and exact signed media-rule proof; historical replay checks capture-time authority and current delivery authorization without renewing capture rules.

The shared learned-rule engine does not broaden a media grant. Protected VoIP bindings must agree with the original signed artifact in authority, incarnation, revisions, intents, scope, validity and media qualification. Typed candidate evidence preserves the exact original bytes. Historical validation reconstructs captured context without requiring a current learned binding or issuing epoch; current task and delivery eligibility are checked independently. Replay cannot renew capture or authorize a different adapter, generic TCP or subscriber traffic. See [control and evidence upgrades](../part3-distributed/media-selection.md#media-control-evidence-upgrades) before changing packet producers or relays.

See [Distributed Media Selection](../part3-distributed/media-selection.md#media-li-compatibility) for eligible source IDs, observation-domain mappings and trusted initial SIP. Grant-based operation requires compatible peers and the LI-owned verified mTLS, encrypted policy/raw storage and reliable forwarding profile.

Enable root-level `li.delivery.capture_source_metadata: true` or `--li-delivery-capture-source-metadata` only when every configured MDF destination is intended to consume the private extension. The default is `false`, preserving existing wire output. New enabled products require actual nonempty node and interface/source identifiers before sequence allocation. Capture time keeps its existing timestamp field and missing-time behavior; unknown observation domains remain distinct from known domain zero.

The extension uses the existing `AttrProprietary` container with the owner envelope required by TS 103 221-2 §5.3.5. The value begins with one unsigned byte containing owner length `9` (`0x09`), followed by the ASCII owner `lippy.cat`, without a NUL terminator. The owner is a fixed lowercase hostname whose labels follow RFC 1123. The owner-defined body carries one-byte source subtype `1`, version `2` and flags (bit zero means domain known), followed by node length, interface length, domain, node and interface. Both lengths are big-endian unsigned 16-bit values, domain is unsigned 32-bit, and identifiers are UTF-8 with a 4096-byte bound each. Unknown domain uses zero; the existing unsigned 16-bit TLV length bound still applies.

`x2x3.DecodeProductCaptureSource` reports unavailable for an absent attribute, an empty, truncated or invalid hostname owner, an unrelated owner, or an unknown subtype. A matching owner without a subtype is an error. For source subtype `1`, unsupported versions, invalid flags, lengths, UTF-8, trailing bytes and duplicate capture-source attributes are rejected. PDU and TLV boundary validation remains strict even when the owner is ignored. SIP X2, RTP X3 and the RADIUS source adapter use the same extension; RADIUS has no observation-domain fact and exports it as unknown.

The initial draft format (`lippycat.capture_source` plus NUL, subtype `1`, version `1`) is no longer emitted or decoded as capture-source metadata. Journal recovery and approved replay preserve already encoded bytes unchanged, so existing draft-format records remain in that format when replayed.

The configured processor/tap identity continues to define delivery context and sequencing. Capture-source changes do not enter the sequence key. The attribute is frozen before deferred RTP ordering and destination fan-out; destinations receive the same encoded source bytes and sequence. Journals retain the exact encoded product through recovery and approved replay. Enabling the setting never synthesizes source metadata into already encoded legacy records, and existing task, expiry, revocation and replay checks remain required.
