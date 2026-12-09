# temporal

SPIFFE-authenticated, Cedar-authorized **custom build of the Temporal server**,
published as the `defakto-spiffe-temporal` container image.

Temporal is a **dependency, never a fork**: this repo imports
`go.temporal.io/server` and wires two plugins into its `authorization.ClaimMapper`
/ `authorization.Authorizer` hooks. A customer runs it on the **stock Temporal
Helm chart** by (1) swapping the `image:`, and (2) mounting a ConfigMap carrying
their trust-domain/issuer config and their Cedar policy. No chart fork.

See the design of record: [Defakto SPIFFE Temporal](https://linear.app/defakto/project/defakto-spiffe-temporal-cdd68326fc1f).

## Authorization model

```
decision = f(identity, namespace, action)
```

- **role_class** ∈ {`service`, `human`} — derived structurally from the SPIFFE
  identity by the claim mapper. Authentication only; it grants no permissions.
- **action** — one RPC, named `<Service>/<Method>`, such as
  `Action::"WorkflowService/QueryWorkflow"`. The image ships groups of RPCs
  (`authz/verbmap.go`), and a permit can name a group, a list, or one RPC.
  Customers add groups with `actionGroups` in config.

| Shipped leaf group | Holds |
|---|---|
| `workflow-read` | Describe, List, Count, Scan, history |
| `workflow-query` | `QueryWorkflow` (runs workflow code) |
| `workflow-start` | Start, SignalWithStart, ExecuteMultiOperation |
| `workflow-signal` | Signal, Update, PollWorkflowExecutionUpdate |
| `workflow-admin` | Terminate, RequestCancel, Reset, Pause, Unpause, UpdateOptions, batch ops |
| `workflow-delete` | `DeleteWorkflowExecution` (both services) |
| `metadata-read` | System, cluster and search attribute info, namespaces, task queues, workers, batch and rule reads, and the OperatorService reads (`ListSearchAttributes`, `ListClusters`, `ListNexusEndpoints`, `GetNexusEndpoint`) |
| `schedule-read` · `schedule-write` · `schedule-delete` | Schedule RPCs |
| `activity-read` · `activity-write` · `activity-admin` · `activity-delete` | Standalone activity and Nexus operation RPCs |
| `worker-ops` | Poll, Respond, heartbeat, ShutdownWorker, sticky reset, worker config update |
| `deployment-read` · `deployment-admin` | Worker deployment, versioning and task queue config |
| `namespace-admin` | Register, Update, Deprecate namespace, workflow rules |
| `cluster-admin` | Every AdminService method and every OperatorService method except the four reads above and the workflow delete |

| Shipped aggregate | Holds |
|---|---|
| `workflow-interact` | `workflow-query`, `workflow-signal` |
| `workflow-client` | `workflow-read`, `metadata-read`, `workflow-start`, `workflow-interact` |
| `schedule-manage` | `schedule-read`, `schedule-write` |
| `activity-manage` | `activity-read`, `activity-write` |
| `read-all` | Every read group. It does not hold `workflow-query`. |
| `delete-all` | Every group that deletes data or its audit trail: workflow, schedule and activity deletes. The shipped policy forbids it. Cluster management deletes (worker deployments and versions, workflow rules, namespaces) are in the admin groups, which are granted by name. |

No aggregate holds an admin leaf group. The only aggregate that holds delete
leaf groups is `delete-all`, which the shipped policy forbids. An RPC the image does not
know is in no group, so only a permit that names it, or a customer group
that holds it, allows it. A new Temporal RPC therefore needs no new image:
add `permit (..., action == Action::"WorkflowService/NewRpc", ...)`.

A new Temporal RPC on `AdminService` or `OperatorService` joins `cluster-admin`
at once, so the shipped forbids and the admin grants cover it. A new
`WorkflowService` RPC has no group, so no `forbid` on a shipped group covers it
until a permit names it, and it stays denied until then. What stops a new
`WorkflowService` RPC from slipping in unclassified is a test, not the policy:
`TestWorkflowServiceClassified` fails the build when an API upgrade adds an RPC
the table does not list.

- **actionGroups** — your own bundles. A member is an RPC such as
  `WorkflowService/QueryWorkflow`, or a shipped or customer group. A group
  cannot reuse a shipped name, name a group that does not exist, or form a
  cycle, and it cannot change what a shipped group holds. So a `forbid` on a
  shipped group keeps covering the same RPCs.

  ```yaml
  actionGroups:
    payments-ops: [workflow-read, WorkflowService/QueryWorkflow]
  ```

  ```cedar
  permit (principal == Workload::"spiffe://corp.example/ns/payments/sa/x",
          action in Action::"payments-ops", resource == Namespace::"payments")
    when { principal.trust_domain == "corp.example" };
  ```
- **policy** — wholly customer-owned Cedar, loaded from the mounted ConfigMap.
  No compiled-in forbid set. The server **refuses to start** on an absent,
  unparseable, or invalid policy. The shipped `reference/policy.cedar` forbids
  the destruction verbs by default. The loader rejects a policy that
  - has a permit that does not pin `principal.trust_domain` to literal values,
  - has a permit with no `action` scope (it would grant every admin group),
  - names a group that does not exist (a typo in a `forbid` would forbid nothing),
  - reads a `principal.<name>` that is not `trust_domain` or a configured
    attribute (it would error and deny every call).

  A name such as `WorkflowService/TerminateWorkflowExection` is only logged as a
  warning, because a policy may name a new RPC before the image knows it.
  After start, a policy file that fails to reload (a syntax error, a deleted
  file) **leaves the previous policy live**. It does not fail closed. Watch
  `defakto_authz_policy_reload{result="error"}` and
  `defakto_authz_policy_loaded_timestamp_seconds`. Reloads wait 100 ms after the
  last file event. That is best effort: it cannot tell that a slow writer has
  finished, so a half-written file can still be read. A file that parses and
  passes the checks but is cut short, for example before a final `forbid`, would
  then go live. Replace the file atomically (write a temp file, then rename it,
  as a ConfigMap mount does) when the whole file must appear at once.

## Trust boundaries to know

- Any trust domain the SPIFFE agent holds a bundle for (federated ones too) can
  authenticate. Every `permit` must pin `principal.trust_domain` to literal
  values, such as `when { principal.trust_domain == "corp.example" }` or
  `when { ["a.example", "b.example"].contains(principal.trust_domain) }` (or
  name one exact Workload). The loader rejects a permit that only reads it, such as
  `principal.trust_domain == principal.trust_domain`, `!= "x"` or `|| true`.
  `trust_domain` is read from the SPIFFE ID and cannot be overridden.
- A JWT-SVID is a bearer token. Serve the frontend over TLS and give each
  cluster its own `workloadAPI.audience`. A token with more than one audience
  is refused.
- `identityMode: observe` is a rollout aid for finding callers that send no
  valid identity before you enforce. It lets such a call through, logs it, and
  **does not evaluate your policy for it**, so a `forbid` does not stop it.
  Only the admin and delete groups, and RPCs with no shipped group, stay
  denied. A caller with a valid identity is still decided by the policy,
  `forbid` rules included. Turn it off once every client sends an identity.
- Temporal's own services (worker, scheduler) carry no JWT-SVID. Set
  `clientCertAuth: true` to identify them by their X.509-SVID client cert
  (URI SAN = SPIFFE ID). Any `authorization` header, even blank, wins and is
  never rescued by a cert. Two checks must both pass, else the caller is unknown:
  1. Temporal's TLS verifies the chain (`requireClientAuth` + `clientCaFiles`).
  2. The mapper verifies the cert again against the Workload API X.509 roots
     of the trust domain in its own SAN. A merged CA file cannot bind a SAN
     to its domain, so without this step any root in it could mint an ID in
     any trust domain. It also checks: not a CA, one canonical URI SAN, in
     date, digitalSignature. No OCSP/CRL: rely on short-lived SVIDs.

```yaml
# Temporal server config (not config.yaml)
global:
  tls:
    refreshInterval: 1m              # reload cert and CA files as they rotate
    frontend:
      server:
        certFile: /spiffe/svid.pem
        keyFile: /spiffe/svid.key
        requireClientAuth: true
        clientCaFiles: [/spiffe/bundle.pem]   # the Defakto X.509 bundle
    systemWorker:                    # the worker and scheduler present this
      certFile: /spiffe/svid.pem
      keyFile: /spiffe/svid.key
      client:
        rootCaFiles: [/spiffe/bundle.pem]
```

  `requireClientAuth: true` refuses any client without a cert during the TLS
  handshake, before a header is read. JWT-only callers (people, CLI) then
  cannot connect to that listener. Keep them on a listener without
  `requireClientAuth`, and give the worker and scheduler the mTLS one
  (`internal-frontend`). A caller that reaches a listener with no
  `requireClientAuth` has no verified chain, so its cert is ignored. Keep the
  bundle file fresh (for example with spiffe-helper); a stale file rejects good
  callers. Check both listeners in observe mode before you enforce.

### Frontend certificate from the Workload API

To skip the sidecar and the cert files, set `frontendTLS.fromWorkloadAPI: true`.
The frontend then presents its own X.509-SVID from `workloadAPI.address`, and
each renewed SVID is used on the next handshake. Client certs are checked
against the Workload API roots, so `clientCaFiles` is not used. Leave
`certFile` and `keyFile` unset and keep `requireClientAuth` in Temporal's
config. Only the frontend server config changes; internode and client TLS
stay as Temporal reads them, so a process that runs `internal-frontend` refuses to start with this setting: run it in its own process and set `global.tls.internode`. Client certs are verified on every connection, resumed ones included, and `clientCertAuth` accepts them with no Temporal chain check. The frontend waits up to 30s for the first SVID,
then exits.

```yaml
# this module's config
frontendTLS:
  fromWorkloadAPI: true
# Temporal server config
global:
  tls:
    frontend:
      server:
        requireClientAuth: false     # true for the worker and scheduler port
```

## Upgrading from the old verb classes

The old classes (`read-only`, `start-signal`, `worker`, `break-glass`,
`forbidden-all`) are gone, and actions are RPCs. Rewrite `action` lists with the
groups above:

| Old class | Now |
|---|---|
| `start-signal` | `workflow-start` and `workflow-interact` |
| `worker` | `worker-ops` |
| `read-only` | `read-all` |
| `break-glass` | `workflow-admin` |
| `forbidden-all` | `delete-all` |

Every permit needs an `action` scope. A permit with no `action` would grant every
RPC that has a shipped group, the admin groups included, so the loader rejects it.
Name the groups, as in `action in [Action::"workflow-client", Action::"worker-ops"]`.
A permit never grants an RPC with no group. Only a permit that names that RPC,
or a customer group holding it, does.

The `delete-all` floor stops only data deletion. It does not stop deployment,
version, rule or namespace deletes, which sit in the admin groups. The shipped
policy grants none of those groups. If you grant an admin group to a wide
principal, add a forbid that excepts the admin tooling workload, because a
forbid beats every permit, including the admin one:

```cedar
forbid (principal,
        action in [Action::"namespace-admin", Action::"deployment-admin",
                   Action::"activity-admin", Action::"cluster-admin"],
        resource)
  unless { principal == Workload::"<admin tooling SPIFFE ID>" };
```

Then permit that workload by exact ID. `DeleteWorkflowExecution` on both
services is in `workflow-delete`, so it stays forbidden.

## Which pods need what

Only the services that take client calls (`frontend` and `internal-frontend`)
load the policy, start the file watcher and connect to the SPIFFE agent.
`history`, `matching` and `worker` pods need none of them, as in the stock image.
Every pod still reads the config file, because `databaseIAM` lives in it.
Decision metrics carry `service_name` set to the listener, so the mTLS
`internal-frontend` and the JWT `frontend` can be told apart.

With `authorizationEnabled: false`, no service loads a policy or connects to
the SPIFFE agent. Temporal's own `global.authorization` settings apply, as in
the stock image. Left unset, every caller may call every API. This lets you adopt the image (for example for `databaseIAM`)
before clients send an identity. `workloadAPI.audience` and `policyPath` are
then optional.

## Layout

```
cmd/server/main.go     custom Temporal server: registers ClaimMapper + Authorizer
authn/                 SPIFFE SVID -> Claims + role_class (no grants)
authz/                 Cedar authorizer, RPC group table, policy source
config/                versioned config contract (Workload API, audience, attributes, policy path)
reference/             shipped policy.cedar + example ConfigMap + stock-chart values
schema/                Cedar entity/action schema (CI/doc artifact)
```

## Develop

Toolchain is pinned in `mise.toml` ([mise](https://mise.jdx.dev)).

```sh
mise install        # Go, golangci-lint, goimports at pinned versions
mise run check      # vet + lint + test — the full PR gate
mise run fmt        # gofmt + goimports
```

CI (`.github/workflows/ci.yaml`) runs `vet`, `test`, and golangci-lint on
changed code. Merging to `main` builds and publishes the image
(`.github/workflows/publish.yaml`).
