# Union Operator reconciliation

The diagram shows the target rollout state: `v1alpha2` is served, used for reconciliation, and configured as the storage version. The checked-in deployment does not enable this state yet. Blue nodes show changes from `main`.

```mermaid
flowchart TD
    WRITE["Create or update UnionTeamServiceAccounts"]
    subgraph ADMISSION["Admission: before Kubernetes stores a write"]
        MUTATE["Mutating admission webhook<br/>Update compatibility annotations on v1alpha2 writes"]
        VALIDATE["Validating admission webhook<br/>Check v1alpha2 writes"]
        KYVERNO["Kyverno: check ServiceAccount name uniqueness<br/>Require v1alpha2 objects to be created in the project-domain namespace"]
        MUTATE --> VALIDATE
        VALIDATE --- KYVERNO
    end
    WRITE -->|"v1alpha2, when enabled"| MUTATE
    WRITE -->|"v1alpha1"| KYVERNO

    subgraph API["Kubernetes API and storage"]
        V1["v1alpha1 API"]
        V2["v1alpha2 API"]
        CONV["Conversion webhook"]
        STORE[("One set of objects<br/>Target storage version: v1alpha2")]
        V1 <--> CONV
        CONV <--> STORE
        V2 <--> STORE
    end
    KYVERNO -->|"All applicable checks pass: v1alpha2"| V2
    KYVERNO -->|"All applicable checks pass: v1alpha1"| V1

    V2 --> ADAPT["Read specs and normalize desired state"]

    ADAPT --> PERSIST["Persist per-ServiceAccount allowlist data"]
    PERSIST --> BQ[("BigQuery")]
    PERSIST -->|"Write succeeds"| RECON["Reconcile ServiceAccounts and legacy Istio resources"]
    PERSIST -->|"Write fails"| RETRY["Return error and retry reconciliation"]

    RECON --> SA["Kubernetes ServiceAccounts and Google Cloud IAM"]
    RECON --> LEGACY["Ensure external HTTP routes and AuthorizationPolicies"]
    RECON --> AUTHZ["Tighter policy cleanup: require the managed-by label<br/>and check ServiceAccount ownership"]

    LEGACY --> ALL["Read desired legacy hosts across all teams"]
    ALL -->|"Read fails"| STOP["Stop legacy host cleanup"]
    ALL -->|"Read succeeds"| CLEAN["Remove stale external HTTP hosts and matching resources.<br/>Delete the HTTP Gateway if no desired hosts remain."]

    ADAPT --> TLS["Build shared external routes for Cloud SQL and native TLS/TCP<br/>for eligible, owned ServiceAccounts"]
    TLS --> SYNC["Reconcile dedicated Istio resources.<br/>Do not adopt same-name objects without both operator labels."]

    classDef changed fill:#dbeafe,stroke:#2563eb,color:#111827
    class MUTATE,VALIDATE,KYVERNO,V2,CONV,AUTHZ,TLS,SYNC changed
```

Kubernetes specs drive cleanup. The operator does not read BigQuery to restore routes. Before switching reconciliation to `v1alpha2`, check that converted specs still expose every intended legacy HTTPS and Cloud SQL host.

Changing the CRD storage version affects new writes. It does not rewrite existing objects. Migrate those objects before removing `v1alpha1` from the CRD's stored versions.

## Rollout stages

BigQuery needs no schema change for native TLS and TCP history. The operator keeps legacy external hosts as bare hostnames in `externalallowlist` and adds one entry per port for native destinations: `api.example.com:443` for TLS, `192.0.2.10:5432` for TCP, and `[2001:db8::1]:443` for IPv6 TCP. Cloud SQL stays in `cloudsqlallowlist`.

The port separator does not identify the protocol. Queries infer the route type from the current API rules: native TLS uses a hostname and native TCP uses an IP. The history does not record the Gateway used. Before deploying, check any queries that assume every `externalallowlist` value is a bare hostname.

```mermaid
flowchart TD
    A["Deploy the webhook-capable image<br/>Keep v1alpha1 reconciliation and storage"]
    B["Start the webhook server and verify it is reachable"]
    C["Serve v1alpha2 with conversion enabled<br/>Keep v1alpha1 reconciliation and storage"]
    D{"Do converted specs preserve legacy HTTPS and Cloud SQL routes?<br/>Do v1alpha2 writers pass a server-side dry run?"}
    E["Stop before switching reconciliation"]
    F["Switch reconciliation to v1alpha2<br/>Keep v1alpha1 storage"]
    F_CHECK{"Do both shared Gateway host lists match the baseline?<br/>Does legacy Cloud SQL connectivity still work?"}
    F_STOP["Stop before switching storage"]
    G["Set v1alpha2 as the storage version<br/>New writes now use v1alpha2"]
    H["Migrate existing objects and verify migration<br/>Then remove v1alpha1 from CRD status.storedVersions"]
    I["Keep both API versions served during the transition<br/>Use v1alpha2 for storage and reconciliation"]
    J["Stop serving v1alpha1 after its remaining clients have migrated"]

    A --> B --> C --> D
    D -->|No| E
    D -->|Yes| F --> F_CHECK
    F_CHECK -->|No| F_STOP
    F_CHECK -->|Yes| G --> H --> I --> J
```

### Rollout checklist

#### 1. Before serving v1alpha2

Confirm the target context and inventory existing objects. Capture the intended legacy HTTPS and Cloud SQL hosts and both live shared Gateway host lists. Deploy the webhook-capable image and start the webhook server. Keep storage and reconciliation on `v1alpha1`.

Check that the webhook Service has a ready endpoint. Use the namespace and Service name from your rendered deployment if they differ from the example.

```bash
kubectl -n union-operator-system get endpointslices \
  -l kubernetes.io/service-name=union-operator-webhook-service \
  -o 'jsonpath={range .items[*].endpoints[*]}{.addresses}{" ready="}{.conditions.ready}{"\n"}{end}'
```

Look for at least one endpoint with `ready=true`. This checks the Service backends, not whether the API server can reach them and trust their TLS certificate.

#### 2. After serving v1alpha2, before switching reconciliation

Keep both versions served and leave storage and reconciliation on `v1alpha1`. With conversion enabled, read a known existing `v1alpha1` object through the `v1alpha2` endpoint:

```bash
kubectl -n '<object-namespace>' get \
  unionteamserviceaccounts.v1alpha2.data.nav.no '<object-name>' -o yaml
```

A successful read of that object as `data.nav.no/v1alpha2` exercises the conversion webhook from the API server. An empty list does not. Compare converted legacy routes against the inventory, including the Cloud SQL routing hints.

To check admission, run the usual GitHub Actions apply command with `--dry-run=server` against an existing object using a `data.nav.no/v1alpha2` manifest and the workflow's normal credentials, cluster, and namespace. Check any other workflow, script, or reconciler that writes the same objects separately. Keep native `v1alpha2` rules out of this stage so the objects remain compatible with `v1alpha1` writers.

Stop before switching reconciliation if any check fails or the converted spec omits an intended egress host.

#### 3. After switching reconciliation, before changing storage

Compare the Gateway host lists against the baseline and verify the [shared external listener](allowlist-routing.md#shared-external-listener-rollout). Test Cloud SQL connectivity from an existing workload. If a host disappears or a spec changes unexpectedly, stop before switching storage. Keep the webhook available and resume from the last verified inventory.

#### 4. After setting v1alpha2 as the storage version

Run the metadata-only rewrite below. Verify every surviving pre-switch object and confirm egress again before removing `v1alpha1` from `status.storedVersions`. Removing the old storage entry does not stop Kubernetes from serving `v1alpha1`.

#### 5. Support both API versions during the transition

Keep both versions served and the conversion webhook available after migration. Use `v1alpha2` for storage and reconciliation; the two API versions expose the same objects, not separate copies.

Existing clients can continue to use `v1alpha1` for legacy-only objects. Move all writers of an object to `v1alpha2` before adding native `v1alpha2` rules to it. Its `v1alpha1` view cannot show those rules, and the compatibility policy can reject `v1alpha1` updates. Confirm that remaining readers and writers have moved before stopping service of `v1alpha1`.

**Rollback boundary:** Before introducing native `v1alpha2` rules, move all writers of the affected objects to `v1alpha2`. Once an object requires that version, the compatibility policy can reject `v1alpha1` updates. Reverting the operator image or flags does not make those rules representable in `v1alpha1`, and switching the storage setting back does not rewrite objects already migrated.

## Runbook: Migrate existing objects to v1alpha2 storage

If the cluster does not expose `storagemigration.k8s.io`, use a metadata-only update to rewrite each existing object. Kubernetes stores the update in the CRD's current storage version. Do not delete and recreate the objects.

1. **Prepare the rollout.** Confirm the Kubernetes context and inventory existing `UnionTeamServiceAccounts` across all namespaces by namespace, name, and UID. Compare legacy HTTPS and Cloud SQL declarations before and after conversion, and capture the live shared Gateway host lists. Keep both API versions served and the conversion webhook reachable. Before rewriting objects, verify that only `v1alpha2` has `storage: true`.
2. **Dry-run a canary.** Replace the placeholders and choose a marker value not already on the object.

   ```bash
   context='<target-context>'
   resource='unionteamserviceaccounts.v1alpha2.data.nav.no'
   namespace='<namespace>'
   name='<object-name>'
   marker='migration.data.nav.no/storage-rewrite=v1alpha2-rollout-1'

   rv=$(kubectl --context "$context" -n "$namespace" get "$resource" "$name" \
     -o jsonpath='{.metadata.resourceVersion}') &&
   kubectl --context "$context" -n "$namespace" annotate "$resource" "$name" \
     "$marker" --overwrite --resource-version="$rv" --dry-run=server -o yaml
   ```

3. **Review and write.** Compare the dry-run output with the current `v1alpha2` object. The UID and spec must match. Review compatibility annotation changes. Stop on admission rejection or unexpected changes. Repeat only the `annotate` command without `--dry-run=server`, using the same resource version. On conflict, re-read the object, confirm its identity and spec, and repeat the dry run.
4. **Account for every object.** Check the canary's marker, spec, and egress before continuing. Record successful writes by UID and reconcile the inventory with concurrent creates or deletes. Objects first written after the storage switch already use `v1alpha2`. A successful `GET` through `v1alpha2` alone does not prove a rewrite.
5. **Verify before retiring `v1alpha1`.** Confirm that every surviving pre-switch object was rewritten and that the legacy Gateway hosts still match the intended declarations. Only then remove `v1alpha1` from `status.storedVersions`. Stop serving it separately, once clients no longer need it. Switching the storage setting back does not undo completed writes.

Rehearse with existing `v1alpha1` objects and the rollout's admission configuration in a dedicated Kind cluster before using this procedure in production.

### Compatibility annotations

When reviewing the converted object and the dry-run output, check these webhook-managed annotations. Do not edit them by hand.

- `data.nav.no/v1alpha1-routing` is a JSON map of per-destination hints, not a copy of the old spec. The key is a generated hash of the ServiceAccount name and destination fields. The values identify legacy internal (`"i"`), external (`"e"`), and Cloud SQL (`"c"`) entries. A converted Cloud SQL destination appears as an IP rule with `protocol: tcp` and `ports: [3307]`. The `"c"` hint preserves its `v1alpha1` representation and history. Cloud SQL uses the shared external gateway in both API versions.
- `data.nav.no/requires-v1alpha2: "true"` marks the whole object when it contains native v1alpha2 rules without legacy routing hints. The v1alpha1 API view cannot represent those rules. Check the v1alpha2 view when verifying that they survived a rewrite.
