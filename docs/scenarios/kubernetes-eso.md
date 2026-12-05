# Scenario: applications in Kubernetes, picking up the new password themselves

[The rotation scenario](rotate-and-sync.md) ends with a manual step: somebody has
to restart the applications so they collect the new password. This document
removes that step, for applications running in Kubernetes.

**It does that without sopuli knowing anything about Kubernetes.** That is the
part worth understanding before the YAML, so section 1 is about the division of
responsibility rather than about configuration.

## What you need to already have

This document assumes you have a Kubernetes cluster and can install things into
it. If you have never used Kubernetes, this scenario is not the place to start —
it is written for the case where the cluster already exists and somebody else
runs it, and you are the DBA being asked how the password gets in there.

Two terms, defined once and then used:

- **Kubernetes** is a system for running applications across a group of machines.
  A **Secret** is Kubernetes' own object for holding a small piece of sensitive
  data — a password, a token — which it then hands to an application as an
  environment variable or a file.
- **ESO** is the **External Secrets Operator**: a Kubernetes add-on that copies a
  secret from an external store — a vault — into a Kubernetes Secret, and keeps
  copying it on a schedule so the Kubernetes side stays in step. It is a separate
  open-source project, not part of this one. From here on this document says ESO.

---

## 1. Who talks to what

The whole arrangement is three parties, and **no party talks to more than two**:

```
        sopuli-dba                     ESO                   your application
            |                           |                            |
            | writes the password       | reads the password         | reads a
            | to the vault              | from the vault             | Kubernetes
            v                           v                            | Secret
      +-----------------+         +-----------------+                v
      |     Vault       | ------> |   Kubernetes    | ------> +----------------+
      |  (the master)   |         |     Secret      |         |  the pod, with |
      +-----------------+         +-----------------+         |  DB_PASSWORD   |
            ^                                                 +----------------+
            |                                                          |
            | sets the same password                                   | connects
            | on the database                                          |
            v                                                          v
      +-----------------+                                     +----------------+
      |     Oracle      | <---------------------------------- |    a login     |
      +-----------------+                                     +----------------+
```

| Party | Talks to | Never talks to |
|---|---|---|
| **sopuli-dba** | the vault, and the Oracle database. With a `kubernetes:` block (section 5), also the Kubernetes API, through `kubectl`, only to annotate an ExternalSecret | a Kubernetes Secret. In this setup it never reads or writes one; a site without ESO can have it write one key instead (section 9). It can log in to the vault with the vault's `kubernetes` auth method, but that login goes to the vault, not to Kubernetes |
| **ESO** | the vault, and the Kubernetes API | any database. It has no idea a database exists |
| **your application** | the Kubernetes Secret, and the database | the vault. It never authenticates to the vault at all |

**Nothing can reach both a Kubernetes Secret and the database.** That is the
property that makes this arrangement worth setting up, rather than an accident of
how the tools happen to be built:

- The credential that lets sopuli change passwords in Oracle never leaves the
  machine or job that runs sopuli. It is not in your cluster.
- If you use the refresh in section 5, the machine that runs sopuli also has a
  kubeconfig. It needs `get` and `patch` on the named ExternalSecrets, which
  cannot read a Secret. But `patch` can change an ExternalSecret's whole spec,
  such as which vault key it reads and which Secret it writes, so limit the
  role to those ExternalSecrets (section 5 has the role).
- The credential that lets ESO read your vault is scoped to reading one path. It
  cannot change a database password, because it has no database access at all.
- Your application never holds a vault credential. It reads a file or an
  environment variable, exactly as it would if somebody had typed the password in
  by hand.

The vault is the only thing both sides touch, and it touches them in opposite
directions: sopuli writes, ESO reads.

**Order matters, and it is already handled.** sopuli only promotes a password to
`current` after the database has accepted it (see
[rotate-and-sync.md](rotate-and-sync.md) section 3). ESO reads `current`. So ESO
can never copy a password the database has not already been given — which is the
failure this whole ordering exists to prevent.

---

## 2. What sopuli writes, exactly

ESO has to be told which field to read, so you need to know the shape of the
document sopuli writes. This is a real document, read back from the vault on
2026-12-05 after two rotations with `creds generate` and `creds apply`, run
against the project's test containers for the `acme` application in
[rotate-and-sync.md](rotate-and-sync.md). Three values are edited:
the two passwords, replaced by a description of what is there, and the operator
identity in `rotated_by`, replaced with a fictional one.

```json
{
  "DB_CREDENTIALS": {
    "acme_app_user": "<the password applications should use>"
  },
  "origin": {},
  "pending": {},
  "policy": {
    "acme_app_user": "app-standard"
  },
  "previous": {
    "acme_app_user": "<the password before the last rotation>"
  },
  "reached": {},
  "rollover": {},
  "rotated_at": {
    "acme_app_user": "2026-12-05T18:38:52.708506Z"
  },
  "rotated_by": {
    "acme_app_user": "dba@workstation"
  },
  "targets": {
    "acme_app_user": [
      "free-pdb"
    ]
  }
}
```

The document came from this line in the config file:

```yaml
secret_template: "vault-dev:acme/{env}/{application}#DB_CREDENTIALS/{account}"
```

which for this account resolved to the vault path `acme/dev/acme`, field
`DB_CREDENTIALS`, key `acme_app_user`.

Three rules govern that shape, and each one matters for writing the ESO manifest:

- **`DB_CREDENTIALS` holds the password applications should use.** It is the
  field your `secret_template` names, and it is the *only* field ESO should ever
  read. `pending` is a candidate that no database has confirmed yet. `previous`
  is the old one, kept so a rollback has somewhere to go.
- **Every top-level key mirrors the shape of that field.** Here `DB_CREDENTIALS`
  is a map keyed by account, so `pending`, `previous` and the stamps are maps
  keyed the same way. Where an application has one account per document, they are
  all plain strings instead. Either way `DB_CREDENTIALS` resolves to a password
  string, which is what makes the ESO side simple.
- **The value ESO reads is a string, not an object.** This is deliberate. The
  alternative shape — one object per account, holding its own current, pending
  and previous — would have made every consumer read a whole document and dig
  through it.

`origin`, `rollover` and `reached` are empty here because nothing is staged.
They describe a staged `pending`, and the promotion clears them with it. When
something is staged, `origin` says whether the tool drew the password or an
external system supplied it. `rollover` marks a `pending` that
`creds rotate --strategy rollover` staged. `reached` records, on MariaDB, the
targets where the first login after a change was spent, and whether it passed.
[UC-1 §3](../use-cases/uc-01-app-credential-sync.md) has the details. ESO has
no use for any of them.

---

## 3. Tell ESO how to reach the vault

This is the standard ESO setup and there is nothing sopuli-specific in it. It is
here so the document is followable rather than a fragment.

A `SecretStore` tells ESO where a vault is and how to authenticate to it. This
one uses Kubernetes authentication, where the vault trusts the cluster's own
identity for a named service account, so there is no vault token to store
anywhere:

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: vault-dev
  namespace: acme
spec:
  provider:
    vault:
      server: "https://vault.example.com:8200"
      # The KV mount and the path prefix, matching `mount:` in the sopuli
      # config. `version: v2` is the KV store that keeps history.
      path: "kv"
      version: v2
      auth:
        # ESO presents the service account's token; the vault checks it with
        # the cluster and issues a short-lived vault token in return. Nothing
        # long-lived is stored in Kubernetes.
        kubernetes:
          mountPath: "kubernetes"
          role: "acme-reader"
          serviceAccountRef:
            name: "acme-secret-reader"
```

**Scope the vault policy behind that role to reading, and to this path.** The
role should not be able to write anything. sopuli writes; ESO reads. A role that
can do both removes the property section 1 is about:

```hcl
# The vault policy attached to the `acme-reader` role.
# Read the data, and its metadata. Nothing else, nowhere else.
path "kv/data/acme/dev/acme" {
  capabilities = ["read"]
}
path "kv/metadata/acme/dev/acme" {
  capabilities = ["read"]
}
```

---

## 4. The ExternalSecret

An `ExternalSecret` says: read this field from that store, put it in a Kubernetes
Secret with this name, and keep doing it.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: acme-db-credentials
  namespace: acme
spec:
  # How often ESO re-reads the vault. One hour is a reasonable default; the
  # trade-off is in section 5.
  refreshInterval: "1h"

  secretStoreRef:
    name: vault-dev
    kind: SecretStore

  target:
    # The Kubernetes Secret ESO creates and maintains. Your application mounts
    # this, and never sees the vault.
    name: acme-db-credentials
    creationPolicy: Owner

  data:
    - secretKey: DB_PASSWORD          # the key inside the Kubernetes Secret
      remoteRef:
        # The vault path, without the `kv/` mount -- ESO adds that from the
        # SecretStore's `path:`.
        key: acme/dev/acme
        # The field inside the document. This is `DB_CREDENTIALS/<account>`,
        # written as a JSON pointer -- `property` walks into the nested map.
        # It matches the `#DB_CREDENTIALS/{account}` half of the
        # `secret_template` in the sopuli config.
        property: "DB_CREDENTIALS.acme_app_user"
```

The one line to get right is `property`. Everything else is ordinary ESO.

**There is no username to read.** The document has no `username` field in this
layout, because the account name *is* the map key — a second copy is a thing that
can disagree with itself. Put the username in your application's ordinary
configuration, where it is not a secret, or add it to the Secret with ESO's
`template:` block. Do not try to read it from the vault.

**Never point `property` at `pending`.** That is a candidate password no database
has accepted yet. Reading it would break every application in the namespace until
the next `creds apply`, and it would look like sopuli's fault.

---

## 5. What happens on a rotation, minute by minute

Assume `refreshInterval: 1h`, a rollover window configured on the account, and
that the sequence in [rotate-and-sync.md](rotate-and-sync.md) is what runs.

| | What happens | What is working |
|---|---|---|
| **T+0** | `creds generate` writes `pending` in the vault | everything. `current` is untouched, so ESO's next refresh sees nothing new |
| **T+0** | `creds apply` sets the new password on Oracle, logs in to confirm it, and promotes `pending` to `current` | everything. The old password still works, because the rollover window is open |
| **T+0 to T+1h** | ESO's refresh interval elapses. Pods still hold the old password | everything, because of the rollover window |
| **T+1h** | ESO reads `current`, updates the Kubernetes Secret. Your application picks it up — immediately if it mounts the Secret as a file and re-reads it, or at its next restart if it reads an environment variable at startup | everything |
| **when you say so** | `creds finish-rollover` closes the window. The old password stops working | everything, if the step above has actually happened |

**The last row is the one that needs a human.** `creds finish-rollover` is not
automatic, and it should not be: only you know whether every consumer has
actually collected the new password. Run `kubectl get secret` and check the
version, or check that the pods have restarted, and then close the window.

Three practical consequences of that table:

**Your rollover window must be longer than your refresh interval.** If
`PASSWORD_ROLLOVER_TIME` is one hour and `refreshInterval` is one hour, the race
is too close. Make the window comfortably longer, or shorten the refresh.

**An environment variable is not updated in a running pod.** ESO updates the
Kubernetes Secret, but a pod that read it into an environment variable at startup
keeps the old value until it restarts. Mounting the Secret as a file and
re-reading it is what makes the update actually take effect without a restart;
otherwise you still need one, and the rollover window is what buys you the time
to do it calmly. ESO can be configured to restart deployments for you — that is
its documentation's business, not this document's.

**Without a rollover window, this becomes an outage.** If the account's profile
grants no window, the old password stops working the instant `apply` runs, and
every pod is broken until ESO refreshes and the pods pick it up. With a
`refreshInterval` of one hour that is up to an hour of failed logins. Configure
a rollover window, or have sopuli ask ESO to refresh at once, below.

### Without the wait: ask ESO to refresh

sopuli can remove the hour between T+0 and T+1h. Name the ExternalSecret in the
application's `kubernetes:` block:

```yaml
applications:
  - name: acme
    accounts: [acme_app_user]
    secret_template: "acme/{env}/{application}#DB_CREDENTIALS/{account}"
    kubernetes:
      context: dev-cluster              # as `kubectl config get-contexts` lists it
      namespace: acme
      external_secret: acme-db-credentials
```

After `creds apply` or `creds rotate` promotes the document, or rolls it back
with `--source previous`, sopuli runs:

```bash
kubectl --context=dev-cluster --namespace=acme \
  annotate externalsecret acme-db-credentials force-sync=<time> --overwrite
```

kubectl gets your environment without sopuli's own variables, every `SOPULI_*`
and `VAULT_TOKEN`. `creds rotate` does not ask when its read-back of the vault
did not show the promoted password: ESO would copy whatever the vault serves.

ESO sees the annotation change and reads `current` at once. The row for T+1h
then happens within seconds of T+0. Your application still has to pick up the
new Secret, so an environment variable still needs a restart, and a rollover
window is still the safe choice.

What this needs:

- `kubectl` in a directory on the `PATH` of the machine that runs sopuli. sopuli
  never runs a `kubectl` from the current directory, or from a relative `PATH`
  entry.
- A kubeconfig with the context named in the block. sopuli never uses the
  current context.
- In that context, `get` and `patch` on the named ExternalSecrets. `kubectl
  annotate` reads the object before it patches it, so `patch` alone is refused.
  Nothing more: the annotation is a timestamp, and no password passes through
  `kubectl`. Name the ExternalSecrets in the role, because `patch` could change
  any part of an ExternalSecret it is allowed:

  ```yaml
  apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata:
    name: sopuli-refresh
    namespace: acme
  rules:
    - apiGroups: ["external-secrets.io"]
      resources: ["externalsecrets"]
      resourceNames: ["acme-db-credentials"]
      verbs: ["get", "patch"]
  ```

- A kubeconfig that logs in without a person. `kubectl`'s input is closed, so a
  login that asks a question fails. Each call stops after 30 seconds, and after
  a timeout the other ExternalSecrets on that context are not tried.

A refresh that fails is the warning `SOPULI-W078`, which names the
ExternalSecret and what `kubectl` said. The run still exits 0: the database and
the vault are right, and ESO reads the new password at its next
`refreshInterval`, as it would have without the block. `--dry-run` lists the
ExternalSecrets it would refresh. A run that promotes nothing refreshes nothing.
`01-configuration.md` §3 has the rules for the block.

---

## 6. Checking it worked

From the database side, the tool's own answer:

```bash
sopuli --config sopuli.yaml creds check --application acme
```
```
ACCOUNT        TARGET    STATE    DETAIL
acme_app_user  free-pdb  IN_SYNC  vault v2 verified by login
```

That says the vault and the database agree. It says nothing about Kubernetes,
because sopuli cannot see Kubernetes. For that half, ask ESO:

```bash
# Has ESO managed to read the vault at all?
kubectl -n acme get externalsecret acme-db-credentials

# Does the Kubernetes Secret hold what you expect? This prints the password,
# so do not do it into a shared terminal or a log.
kubectl -n acme get secret acme-db-credentials \
  -o jsonpath='{.data.DB_PASSWORD}' | base64 -d
```

If those two agree and the database says `IN_SYNC`, the loop is closed and you
can run `creds finish-rollover`.

**One column will mislead you.** `kubectl get secretstore` prints a
`CAPABILITIES` column, and for this store it says `ReadWrite`:

```
NAME        AGE     STATUS   CAPABILITIES   READY
vault-dev   6m51s   Valid    ReadWrite      True
```

That describes what ESO's vault support *can* do in general — it can write to a
vault, given a role that allows it. It says nothing about what your role is
allowed to do, and it does not change when you tighten the policy. To find out
whether the role really is read-only, ask the vault: log in with the service
account and try a write, which is what
[`../../test/k8s_eso_probe.py`](../../test/k8s_eso_probe.py) does.

---

## 7. Has any of this been run, or is it just written down?

It has been run. This section says exactly what was run and what was not, so
you can tell the measured parts from the reasoned ones.

[`test/k8s_eso_probe.py`](../../test/k8s_eso_probe.py) in this repository
stands the whole arrangement up on a throwaway cluster and checks it.
**It does not keep a copy of the manifests above — it reads them out of this
file** and applies those. A copy would drift away from the document over time,
and a check that passes against its own stale copy is worse than no check at
all.

```bash
python test/k8s_eso_probe.py
```

Run on 2026-12-05 against Kubernetes 1.36.1 (the cluster built into Docker
Desktop), ESO 2.10.0, and sopuli at commit `3a29921b`. The last part of
what it printed — the setup before this is Vault, ESO and the vault role being
created:

```
=== sopuli writes the credential to the vault =========================
  $ ... vault kv metadata delete -mount=kv acme/dev/acme
  $ sopuli.exe --config ...\sopuli.yaml --vault-token-file ...\vault-token.txt creds generate --promote --offline --application acme

=== what sopuli actually wrote ========================================
  $ ... vault kv get -mount=kv -format=json acme/dev/acme
  top-level keys written:    ['DB_CREDENTIALS', 'origin', 'pending', 'policy', 'reached', 'rollover', 'rotated_at', 'rotated_by']
  top-level keys documented: ['DB_CREDENTIALS', 'origin', 'pending', 'policy', 'previous', 'reached', 'rollover', 'rotated_at', 'rotated_by', 'targets']
  absent as expected: previous -- no `current` existed to move (first adoption)
  absent as expected: targets -- no database confirmed anything (`--promote` asks none)

=== applying the document's own manifests =============================
  $ kubectl -n sopuli-test delete externalsecret acme-db-credentials --ignore-not-found
  $ kubectl apply -f -
  $ kubectl apply -f -

=== does ESO produce the Kubernetes Secret? ===========================
  $ kubectl -n sopuli-test wait --for=condition=Ready externalsecret/acme-db-credentials --timeout=120s
externalsecret.external-secrets.io/acme-db-credentials condition met
  $ kubectl -n sopuli-test get secret acme-db-credentials -o jsonpath={.data.DB_PASSWORD}
  sha256 in the vault:             63c97ad1ff59
  sha256 in the Kubernetes Secret: 63c97ad1ff59

=== is ESO's vault role really read-only? =============================
  $ kubectl -n sopuli-test create token acme-secret-reader --duration=10m
  $ kubectl -n sopuli-test exec -i deploy/vault -- sh -c <script>
  logged in as acme-secret-reader through the `acme-reader` role: ['READ_OK', 'WRITE_DENIED']

=== result ============================================================
  PASS: the manifests in docs/scenarios/kubernetes-eso.md work as written.
  PASS: `property: DB_CREDENTIALS.acme_app_user` resolves against a document
        sopuli wrote, and the value reaches a Kubernetes Secret unchanged.
  PASS: the vault policy in section 3 permits the read and refuses a write.
```

The password itself is never printed. The two lines above are the first twelve
characters of a SHA-256 of each side's value — a fingerprint, which is enough
to see that the two agree and no use to anyone reading over your shoulder.

**Two lines are edited before the manifests are applied**, and the script says
so each time it does it. Both are placeholders that no example could avoid
having:

| In this document | What the test uses instead |
|---|---|
| `namespace: acme` | `namespace: sopuli-test`, the throwaway namespace |
| `server: "https://vault.example.com:8200"` | the address of the throwaway Vault inside the cluster |

Everything else is applied exactly as it is written above: the `property`
pointer, the whole Kubernetes authentication block, the vault policy, the KV
mount name and the path.

### What that establishes

- **The `SecretStore` in section 3 is accepted by ESO and works.** ESO logged
  in to the vault as the `acme-secret-reader` service account through the
  `acme-reader` role, with no vault token stored anywhere in the cluster.
- **The vault policy in section 3 is the right shape.** It permits the read ESO
  needs, and a write with the same credentials is refused. That is section 1's
  claim about direction — sopuli writes, ESO reads — checked rather than
  asserted.
- **The `ExternalSecret` in section 4 works, `property` included.** The
  `DB_CREDENTIALS.acme_app_user` pointer resolved against a document sopuli
  itself wrote, and the password arrived in the Kubernetes Secret unchanged.
- **The document shape in section 2 is what sopuli writes**, with two keys
  missing for a reason worth knowing: the test has no database, so it writes
  the password with `creds generate --promote`. `previous` holds whatever
  `current` held before, and there was no earlier `current`. `targets` records
  which databases *confirmed* the password. It is written when `creds apply` or
  `creds rotate` promotes a `pending`, which happens only after every target
  the config declares has confirmed it. `creds generate --promote` asks no
  database, so it does not write it ([UC-1 §4](../use-cases/uc-01-app-credential-sync.md#--promote-and-its-exception-to-invariant-7-decided-in-257)
  says what it does with an existing one). A completed rotation —
  which is what section 2 was captured from — has both. Every other key in
  section 2 is there after `creds generate --promote` too: `pending`, `origin`,
  `rollover` and `reached` are written empty, as they are after a promotion.

### What it does not establish

- **Anything about TLS.** The test's vault is plain HTTP inside the cluster.
  Section 3's `https://` address is what you should use and is not what was
  tested.
- **Anything about a real vault.** The test uses Vault in development mode:
  in memory, unsealed, with a known root token. The authentication *path* is
  the real one; the server is not a real deployment of one.
- **That an application picks the Secret up.** Nothing consumed the Kubernetes
  Secret. That half is your deployment's business and is unchanged by any of
  this.
- **The timings in section 5.** Nobody waited an hour for a refresh, and there
  was no Oracle and therefore no rollover window. Section 5 is reasoning about
  how the pieces compose, not a measurement.

### The refresh, run by hand

The refresh in section 5 was run on 2026-11-25 (#1706) against the objects the
probe leaves up with `--keep`: ESO 2.10.0 on Docker Desktop's cluster, Kubernetes
v1.36.1, the probe's in-cluster Vault through `kubectl port-forward`, and the
tier-1 PostgreSQL 16 container as the database. The application had the
`kubernetes:` block of section 5, with `context: docker-desktop`,
`namespace: sopuli-test` and `external_secret: acme-db-credentials`.

- Before the run, the ExternalSecret's `refreshInterval` was `1h` and its last
  refresh was at 20:05:36. `creds rotate` finished at 20:06:30, and ESO's
  `status.refreshTime` was 20:06:30. The Kubernetes Secret's SHA-256 changed
  from `27dd5292b527` to `1438595e8251`, the hash of `current` in vault
  version 3. The row's last two actions were:

  ```
  vault_promote            promoted `pending` to `current` in v3
  external_secret_refresh  asked ESO to refresh ExternalSecret sopuli-test/acme-db-credentials on context docker-desktop
  ```

- A `creds apply` straight after reported `IN_SYNC`, `nothing changed`, and
  left the `force-sync` annotation as it was.
- A service account holding the role above, `get` and `patch` on
  `acme-db-credentials` only, annotated it (`kubectl --as`). With `patch`
  alone it was refused: `cannot get resource "externalsecrets"`. With the role,
  it was refused reading the Secret and annotating another ExternalSecret.
- With `context: no-such-context`, `creds rotate` promoted, exited 0, and
  printed:

  ```
  could not ask ESO to refresh ExternalSecret sopuli-test/acme-db-credentials on context no-such-context: kubectl exited 1: error: context "no-such-context" does not exist. ESO reads the vault again at its next refreshInterval
  ```

---

## 8. With OCI Vault as the store

The arrangement in section 1 is the same with an OCI vault as the master. Two
things differ, and both make the ESO side simpler.

**A ref is the OCI secret name.** With one account per secret, a template such
as `acme-dev-{account}#password` makes one OCI secret per account, named
`acme-dev-acme_app_user`, whose content is a JSON document with a `password`
field. ESO reads that secret by name and that field by `property`.

**A pending password is a PENDING version, not a field.** ESO's Oracle provider
reads the CURRENT version unless `remoteRef.version` names another stage. So
ESO cannot see a password `creds generate` staged until `creds apply` has set
it on every target and promoted it. Do not set `version`.

A secret shared by several accounts keeps the layout of section 2 inside one
version, and `property` walks into it as section 4 does.

The `SecretStore` below uses an API key, the one auth ESO's Oracle provider
offers for a cluster outside OCI. Its `secretRef` has no field for a
passphrase, so the key must have none. In OCI's own Kubernetes service, use
`principalType: Workload` or `InstancePrincipal` instead, and store no key at
all.

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: oci-vault
  namespace: acme
spec:
  provider:
    oracle:
      vault: ocid1.vault.oc1.eu-frankfurt-1.exampleuniqueid
      region: eu-frankfurt-1
      principalType: UserPrincipal
      auth:
        user: ocid1.user.oc1..exampleuniqueid
        tenancy: ocid1.tenancy.oc1..exampleuniqueid
        secretRef:
          privatekey:
            name: oci-api-key
            key: privateKey
          fingerprint:
            name: oci-api-key
            key: fingerprint
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: acme-db-credentials
  namespace: acme
spec:
  refreshInterval: "1h"
  secretStoreRef:
    name: oci-vault
    kind: SecretStore
  target:
    name: acme-db-credentials
  data:
    - secretKey: DB_PASSWORD
      remoteRef:
        key: acme-dev-acme_app_user   # the OCI secret name
        property: password
```

**Give ESO's principal read access to secret bundles only.** sopuli's own
principal needs to manage secrets; ESO's needs to read them, and nothing else,
as section 3 says for HashiCorp.

### What was run

On 2026-10-30, against Kubernetes 1.36.1 (the cluster built into Docker
Desktop), ESO 2.10.0, an OCI vault, and Oracle AI Database 26ai Free. The
manifests were those above, with the run's own names and OCIDs in them. Unlike section 7, the script is a one-off and is not in this
repository. After each step it forced ESO to read the vault again, and logged
in to the database with the password ESO had put in the Kubernetes Secret:

| After | OCI versions | The password ESO served |
|---|---|---|
| `creds generate --promote`, `creds apply` | 1 CURRENT | logged in |
| `creds generate` | 1 CURRENT, 2 PENDING | logged in, and was the same as before |
| `creds apply` | 1 PREVIOUS, 2 CURRENT | logged in, and was new |
| `creds rotate --confirm` | 1 DEPRECATED, 2 PREVIOUS, 3 CURRENT | logged in |
| `creds apply --source previous --confirm` | 1 DEPRECATED, 2 CURRENT, 3 PREVIOUS | logged in, and was version 2's |

The password was never printed. The run establishes that ESO reads the
version sopuli made CURRENT and ignores a PENDING one, and that a rollback
reaches ESO as an ordinary change. It does not establish the IAM policy: the
API key belonged to a user who can manage the vault, so a read-only policy for
ESO was not tested.

---

## 9. Without ESO: sopuli writes the Secret's key

A cluster without ESO gets the new password when somebody edits the Secret by
hand after the rotation. Without a rollover window, the application is down
until they do. Instead, the `kubernetes:` block can name one key of an
existing Secret, and sopuli sets it to `current` after each promotion
([C19](../decisions/log.md#c19)):

```yaml
applications:
  - name: acme
    accounts: [acme_web_user]
    secret: "vault-dev:acme/pg-dev#DB_CREDENTIALS/{account}"
    kubernetes:
      context: prod-cluster
      namespace: acme
      secret: acme-db            # must already exist
      key: DB_PASSWORD           # holds the password alone
```

This gives up the property in section 1: the machine that runs sopuli can now
reach both the database and a Secret. It is what a DBA without ESO already
does by hand, with the same kubeconfig.

**What sopuli does.** It runs `kubectl get secret acme-db --output=json`,
changes `data.DB_PASSWORD` in memory, and sends the whole Secret back to
`kubectl replace --filename=-` on standard input. The other keys are kept. The
Secret carries its `resourceVersion`, so if somebody changed it in between,
the write fails with `Conflict` and nothing is overwritten.

**What it will not do.** It never creates the Secret or the key. It writes the
key only where it is empty or holds the account's `current` or `previous`
password. A key that holds anything else, such as a connection string, is left
as it was. So the first time, create the key empty, or put the current
password in it by hand.

**Without `kubectl`.** The tool looks for `kubectl` on `PATH` before it
changes anything. If it is not there, the run is refused with exit 5 and
nothing changes. `--dry-run` shows the plan with `SOPULI-W080` instead.

**When it fails.** The database and the vault are not rolled back. The run
prints `SOPULI-W079`, naming the key and kubectl's reason, and exits 4. Run
`creds apply` again once the cause is fixed: it sets the key and changes
nothing else. Do that before the next rotation. After two rotations whose
writes both failed, the key holds a password the vault no longer has, and you
set it by hand.

**The role.** A scheduled run needs a kubeconfig of its own. Give it `get`
and `update` on the named Secrets and nothing else. That is all the write
uses:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sopuli-secret-writer
  namespace: acme
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["acme-db"]
    verbs: ["get", "update"]
```

`get` reads every key of the Secret, so name Secrets that hold this
application's credentials and nothing else. `kubectl` runs under a 30-second
limit, so a kubeconfig that waits for a person to log in fails and is
reported.

### What was run

On 2026-12-05, against Kubernetes 1.36.1 (the cluster built into Docker
Desktop) and PostgreSQL 16 from the tier-1 stack. The kubeconfig context
impersonated a service account bound to the role above. A rotation:

```
$ sopuli --config k8s.yaml creds rotate --confirm
Plan: 1 account x 1 target = 1 rotation   [dev]

ACCOUNT        TARGET  INTENT                                                                                       SECRET
acme_web_user  pg-dev  generate, vault_write_pending, verify, password_set, vault_promote, kubernetes_secret_write  vault-dev:acme/pg-dev

After a promotion, these Secret keys are set to `current`:
  key 'DB_PASSWORD' of Secret sopuli-c19/acme-db on context c19-writer

ACCOUNT        TARGET  STATE    DETAIL
acme_web_user  pg-dev  IN_SYNC  changed and verified by login

1 changed, 1 promoted to `current`

rotation: staged 1 document, promoted 1 document

2 notes:
  set key 'DB_PASSWORD' of Secret sopuli-c19/acme-db on context c19-writer to `current`
```

The second note, not shown, is the stack's `sslmode: disable` warning. The key
then held the vault's `current` and the Secret's other key was unchanged.

With `update` taken out of the role, a rotation changed the database and the
vault, and then:

```
  did not set key 'DB_PASSWORD' of Secret sopuli-c19/acme-db on context c19-writer to the current password of acme_web_user: kubectl replace exited 1: Error from server (Forbidden): error when replacing "STDIN": secrets "acme-db" is forbidden: User "system:serviceaccount:sopuli-c19:writer" cannot update resource "secrets" in API group "" in the namespace "sopuli-c19". The database and the vault were not rolled back, so the application may still hold the old password. Run `creds apply` again once the cause is fixed
```

It exited 4. With `update` back, `creds apply` set the key and exited 0, and
the next `creds apply` changed nothing. A key that held a value the vault did
not know was left as it was, and the run exited 4. No output contained the
password.

---

## What is not built yet

Said plainly rather than left for you to discover:

- **sopuli does not restart pods.** It writes the vault, and with a
  `kubernetes:` block it either asks ESO to refresh (section 5) or writes one
  key of a Secret (section 9). If you want the pods restarted automatically,
  that is ESO's feature, or your deployment's, not this project's.
- **sopuli writes to two of the stores ESO can read:** HashiCorp Vault and OCI
  Vault (section 8). A `file` store is one encrypted file on the tool's own
  machine, for development and CI, and ESO cannot read it.
- **The manifests are checked against one ESO version, and that version will
  move.** Sections 7 and 8 have the details of what was run. It was ESO 2.10.0; ESO's
  own API has changed between major versions before, and `apiVersion:
  external-secrets.io/v1` is the line most likely to need changing. If your
  cluster runs a different version, read its documentation before assuming the
  YAML above is current.

---

## Next

- [rotate-and-sync.md](rotate-and-sync.md) — the rotation itself, in detail.
- [../security-model.md](../security-model.md) — what the tool can and cannot do.
- [../design/01-configuration.md](../design/01-configuration.md) §7 — the full
  SecretRef syntax, if your layout is not the one above.
- [../use-cases/uc-01-app-credential-sync.md](../use-cases/uc-01-app-credential-sync.md)
  §3 — the document shape as a specification rather than an example.
