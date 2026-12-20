# sopuli-dba — Configuration Reference

Depends on: `00-principles.md` (P3 defines precedence)

---

## 1. Two shapes for an application, and a third declaration beside them

**One application, and every target is its own → no `applications:` section.**
Put the binding keys at the top level and the file reads like a straightforward
target list. This is the shape most users will ever need.

```yaml
# yaml-language-server: $schema=./sopuli-config-5.11.schema.json
version: 1

vaults: {}          # named secret stores
targets: []         # explicit database endpoints
target_sets: {}     # generated database endpoints (§4)
groups: {}          # named sets of targets
policies: {}        # password + rotation policies
defaults: {}        # inherited settings
profiles: {}        # how this run is invoked (interactive / ci / scheduled) — §5

# --- the single application, inline ---
accounts: []            # which database accounts the tool manages
secret_template: ""     # where each account's password is mastered
policy: ""              # which policy governs them
overrides: []           # per-label exceptions to the above
```

**Two or more applications → move those four keys into `applications:`.**

```yaml
applications:
  - name: acme
    accounts: [...]
    secret_template: "..."
    policy: app-standard
  - name: reporting
    accounts: [report_reader]
    secret_template: "..."
```

The two forms are mutually exclusive: any of the inline binding keys —
`accounts`, `secret`, `secret_template`, `policy`, `overrides`, `roles` and
`roles_exact` — alongside
`applications:` is a validation error, not only `accounts:`. A leftover
top-level `secret_template:` after a file is converted would otherwise be
silently ignored, which is the mistake §1 calls the one with the worst
consequences.

The inline form is exactly sugar for a single unnamed application entry —
everything below applies to both, with one boundary worth knowing:

**The inline form carries only those seven keys.** `targets`, `vault`, `oracle`,
`mariadb`, `mssql`, `kubernetes` and `name` are available only inside `applications:`, because at the top level
`targets:` already means the estate's explicit target list and cannot also mean
one application's target selector. An inline application therefore applies to
all targets, which is the documented default anyway; needing any of those keys
is the point at which a file moves to the `applications:` form.

That boundary is what decides the shape of a real file, more often than the
number of applications does. An estate whose targets exist for more than one
purpose — the worked example in §2 has a CDB root for common-user maintenance —
cannot be bound by the inline form at all, because "all targets" would include
the ones this application has nothing to do with. §2 shows what that looks like.

**The two shapes above are two shapes of one thing — an application binding —
and they are not the whole file.** A third declaration sits beside them:

```yaml
personal_accounts:
  # By name: a short list somebody reviews.
  - accounts: [jdoe, asmith]
    targets: [appdb-dev-alpha]
    policy: personal-standard

  # Or by a predicate, resolved against the database at run time.
  - profile: DEV_USERS
    policy: personal-standard
```

**`personal_accounts:` is UC-2's** ([H1](../decisions/log.md#h1)), specified in
[`../use-cases/uc-02-personal-account-passwords.md`](../use-cases/uc-02-personal-account-passwords.md) §2.
It is deliberately *not* an application binding, for the reason the next section
gives: nothing masters a personal account's password, so none of the three things
an application entry exists for applies to one. What it carries:

| Key | Meaning |
|---|---|
| `accounts` | the accounts this entry declares, by name |
| `profile` | **a predicate**: every account carrying this database profile |
| `role` | **a predicate**: every account granted this database role |
| `targets` | the same selector an application entry takes — names, `group:` or `match:`; absent means all targets |
| `policy` | the name of an entry in `policies:` |

**Exactly one of `accounts`, `profile` and `role`**, and writing two is refused
rather than read as a union or an intersection — neither reading is the obvious
one, and an ambiguous whitelist is what invariant 5 exists to prevent. Two entries
say the union unambiguously; the section is a list.

**A predicate exists because enumerating four hundred developers is transcription
rather than review**, and it amends invariant 5's first sentence — what counts as
*declared* — while leaving its second exactly as written. `account list` resolves
it and reports what it matched; a reset names its account on the command line and
refuses any name the predicate does not admit. The cost is stated in UC-2 §2
rather than buried: predicate membership is controlled by whoever assigns the
profile or grants the role, not by whoever reviews this file.

**Resolution is not a load-time question**, so nothing here checks it. Whether
`profile: DEV_USERS` names a profile that exists is asked of a database by the
verb that resolves it, and §2's asymmetry is what it answers with: a profile that
does not exist is a misspelling and is refused, while one that exists and matches
no accounts is a true answer about today's estate and is not an error.

**A name may not be declared twice** — not twice in this section, and not once
here and once as an application account. The two carry different guarantees, one
mastered by a secret and one handed to a person, so a name in both leaves the
whitelist ambiguous about which applies and the validator refuses rather than
picking (§10). Compared by `upper()`, because that is how a selector
matches: `--account jdoe` reaches a declared `JDOE`. **The enumerated form is all
a file can check** — an account that a *predicate* admits and an application
declares is a collision only a database can see, which is the cost H1 accepted,
and the verb that resolves the predicate is where it has to be caught.

**No `secret` and no `secret_template`**, and their absence is the point rather
than an omission: there is nothing to bind an account to when nothing masters its
password.

**A fourth declaration, and it declares a place rather than an account.**

```yaml
reset_records:
  vault: kv
  prefix: sopuli/personal-resets
```

**`reset_records:` is where UC-2 journals a reset** — *who* reset a personal
account, by which path, and where it was delivered ([H2](../decisions/log.md#h2)). It is specified in
[`../use-cases/uc-02-personal-account-passwords.md`](../use-cases/uc-02-personal-account-passwords.md) §3.

| Key | Meaning |
|---|---|
| `vault` | the name of an entry in `vaults:`, resolved like every other store reference |
| `prefix` | the path records are written under |

**One destination for the estate, not one per account.** A record's own path is
*derived* — one per (target, account), built beneath the prefix — because that pair
is what two concurrent resets collide on. What an operator chooses is where the
journal lives; what a run chooses is which record in it. **The prefix has no
default**, deliberately: a default would put records somewhere this file does not
say, in a store this file does name, so nobody could tell where the journal is by
reading the configuration.

**It is not the delivery target, and the two must not be conflated.** On the unseen
path the password is written where only the *person* can read it; this holds what
happened. Two objects, two lifetimes, and a store that happens to be the same store
does not make them one thing (UC-2 §3.5). **The record never holds the password
in any representation** — not the value, not a hash, not a verifier — which is
invariant 2 and is asserted against the serialised document rather than trusted to
each writer.

**Its path is also what UC-2's advisory lock keys on** (UC-2 §3.3), which is why the
block is a prerequisite of the reset verb rather than an accessory to it. Nothing
else about locking changes: the same `locks/` prefix, the same CAS, the same
fencing token, the same `lock break`. `lock status` finds these locks by listing
this prefix, not by enumerating keys under it, because the block declares a region and a predicate-declared account has no name
until a database is asked.

**Absent is a documented mode rather than an error.** The seen path may have no
store at all — that is the site `manual` exists for — so a reset with nothing
declared here writes no record, takes no lock, warns at plan time and runs (UC-2
§3.1, §3.4). Refusing would take the fallback away from the estates it exists for.

**A fifth declaration, and the last of UC-2's.**

```yaml
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
  notify:
    method: webhook
    webhook:
      url: { env: SOPULI_NOTIFY_WEBHOOK }
```

**`delivery:` is how a personal account's new password reaches its owner**,
specified in
[`../use-cases/uc-02-personal-account-passwords.md`](../use-cases/uc-02-personal-account-passwords.md) §6.

| Key | Meaning |
|---|---|
| `method` | one of the methods below. Absent means `vault_wrapped` |
| `<method>` | a sub-block of the same name, carrying that method's own settings |
| `notify` | the low-trust channel that says a password is ready |

The methods are `vault_wrapped`, `vault_path`, `one_time_link`,
`onepassword_share`, `manual` and `smtp_encrypted`. **Every method except
`manual` is *unseen***: the tool puts the value where only the person can fetch
it, and nobody else sees it. **`manual` is the *seen* method.** It prints a
working password to the DBA's terminal. It is `CLAUDE.md` invariant 2's fourth
permitted plaintext path, and UC-2 §6.5 has the guards that keep it narrow.

**`vault_wrapped` is the default because it works against a stock Vault.** Every
other unseen method needs infrastructure the tool does not create — identity auth
and a templated policy, a Yopass deployment, a password-manager account — and a
default an estate could not use would fall back to `manual`, which is the path
that shows somebody a live password. Availability rather than preference.

**The selected method's sub-block must exist**, and is refused at load when it
does not (§9b). Every method needs something: a wrapping token needs a TTL, a link
needs a server address, `manual` needs `force_expire: true`. A block that could be
omitted would make "delivery is configured" mean "a word was typed", and the
failure would arrive once a password had already been drawn.

**A sub-block for a method that is *not* selected is left alone**, which is the
opposite of §1's rule for the inline application keys — and the difference is real
rather than an inconsistency. A leftover top-level `secret_template:` silently
*governs*; an unselected `vault_wrapped:` block silently does nothing, and keeping
one is how somebody switches between configurations.

**"Left alone" means its presence is not refused and its keys are not judged — not
that it is unread.** Every method block that is written must be an object, selected
or not, because the published schema says so and the tool must never be the looser
of the two (§9b's whole division is that the schema is the incomplete check). So
`vault_wrapped: 15m` is refused and `vault_wrapped: { tt1: 15m }` is not: the first
is a claim about the file's grammar, and the second is a claim about a method's
settings, which belongs to that method's issue.

**`manual:` requires `force_expire: true`**, and the key has no default:

```yaml
delivery:
  method: manual
  manual:
    force_expire: true
```

`force_expire: true` is one of the seen path's guards (UC-2 §6.5), and the one
that lives in the file rather than in a run. `false` is **refused rather than
honoured**, and the key is required rather than defaulted to `true`, for the same
reason: defaulting would give the guard silently to an estate that never wrote it
*and* to one that deliberately asked for the opposite, so the file would say one
thing and the run would do another — in the direction that reads as protection.
The block is read only when `manual` is the selected method, so a `manual:` block
kept beside `method: vault_wrapped`, for switching between them, is still
unjudged.

**`vault_wrapped:`** is the default method's sub-block:

```yaml
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
    vault: vault-handover    # optional
```

`ttl` is **required**, on `force_expire`'s argument read for a different guarantee:
a wrapping token's whole safety story is that it stops working, so how soon is not
a number to inherit from a tool's default. The value is a Vault duration and is
**passed through rather than parsed** — Vault owns that grammar, and a second
implementation of it here would disagree with the server silently — so what the
file is checked for is the shape, `15m` or `900s` or `1h`. A typo is then a config
error rather than a 400 after a password has been drawn.

`vault` is **optional**, and omitting it takes §3's chain: the target's `vault:`,
then `defaults.vault`. It deliberately does **not** fall back to
`reset_records.vault` — UC-2 §3.5 keeps the journal and the delivery target apart
as two objects with two lifetimes, and a default that joined them would leave a
reader unable to tell an estate that chose one store from one that never chose.

**`num_uses` is refused rather than accepted and ignored.** A response-wrapping
token is single-use by construction, so the key can only describe a guarantee Vault
is already making — and a file that sets `num_uses: 1` reads as an estate having
chosen something. This is the case that shows why each method's keys belong to that
method's issue: the answer is a fact about the service behind it, and nothing in a
config layer could know it.

**`vault_path:`** writes the password to a KV v2 path that only the person's own
Vault identity can read (UC-2 §6.6, decided in
[#447](../decisions/log.md#447)).

```yaml
delivery:
  method: vault_path
  vault_path:
    ttl: 8h
    prefix: personal
    vault: vault-handover    # optional
```

The value goes to `<prefix>/<account>/<target>` in the store's KV v2 mount, with
the account named as the database stores it.

`ttl` is **required**, as `vault_wrapped`'s is. The value at the path is a
working password until Vault deletes it, and the `ttl` is when: it becomes the
path's `delete_version_after`. It is checked for the same shape, `30m`, `8h` or
`168h`.

`prefix` is **required**. The person's policy names the same prefix, so a default
would be a path the file does not show. It is checked and normalised as
`reset_records.prefix` is: a `.` or `..` segment is refused, because it would put
the password outside the path the policy covers, and so are the characters no
store path may hold. `*`, `+`, `{` and `}` are refused too, because the policy
repeats the prefix, and in a Vault policy path they are wildcards or a template.

`vault` is **optional**, with `vault_wrapped`'s chain.

**`one_time_link:`** hands the person a link that a Yopass server opens once
(UC-2 §6.6, decided in #445). It needs the `yopass` extra, which carries `httpx`
and `pysequoia`.

```yaml
delivery:
  method: one_time_link
  one_time_link:
    base_url: https://yopass.example.com
    ttl: 1h
    split_key: false    # optional
    public_host: read.example.com    # optional
```

`base_url` is **required**: the Yopass server's address. It must be `https://`,
or `http://` to `127.0.0.1`, `::1` or `localhost`, by the rule a vault address
follows (§3a). The person's browser loads the page that reads the key from this
address, and a page sent in clear can be changed on the way. It must name a
host. It may not hold a user name or a password, because everything before the
`#` goes into every link. It may not hold a `?` or a `#`, because the link puts
its own fragment after it. One trailing `/` is dropped.

`ttl` is **required**, as `vault_wrapped`'s is: the link stops working, and how
soon is what the method promises. It is checked for the same shape, and the
server is sent the number of seconds. Which values the server accepts is its own
setting, so the file is not checked for that: a run reads the server's
`/config` before a password is drawn, and refuses a `ttl` the server would
refuse, with exit 5. A server without custom expiry accepts `1h`, `24h` and
`168h`.

`split_key` is **optional**, `false` by default. When it is `true`, the tool
prints the link without the key and the key as two values, for two channels. It
also splits, whatever this says, when the server reports
`DISABLE_ONE_CLICK_LINK`, or reports `PREFETCH_SECRET` false (UC-2 §6.6).

`public_host` is **optional**: a host name alone, with no scheme, port or
path. The link is built on the `PUBLIC_URL` the server reports, and it carries
the key, so a `PUBLIC_URL` whose host is neither `base_url`'s nor this one is
refused at plan time, with exit 5 (#1852). Write it where the tool reaches
the server by one name and people open links by another.

There is no key for one-time. The tool always asks the server for a one-time
secret.

**`onepassword_share:`** hands the person a 1Password share link that opens
once (UC-2 §6.6, #446). It needs the `onepassword` extra, which carries
1Password's SDK. The SDK runs on Python 3.9 to 3.13, and on Linux needs
glibc 2.32 or later.

```yaml
delivery:
  method: onepassword_share
  onepassword_share:
    onepassword_vault: acme-handover
    ttl: 24h
    token: { env: OP_SERVICE_ACCOUNT_TOKEN }
```

`onepassword_vault` is **required**: the title of the 1Password vault the tool
creates the item in. It is not called `vault`, because in the other methods
`vault` names an entry under `vaults:`.

`ttl` is **required**, as `vault_wrapped`'s is. It must be one of the expiries
1Password offers: `1h`, `24h`, `168h`, `336h` or `720h`. A run also checks the
account's sharing policy before a password is drawn. It refuses, with exit 5,
a `ttl` longer than the policy's maximum and a policy that does not allow a
link anyone can open. A `--dry-run` skips this check, because it needs the
token, but still checks that the SDK is installed.

`token` is **required**: the service account token, named as an environment
variable or a file, never written here (C9). The service account needs read,
write and share items on the vault.

There is no key for view-once. The tool always asks for it.

**The tool does not validate the keys inside the sub-block of
`smtp_encrypted`**, because it is not built, so a typo inside it is accepted.
**`config validate` warns when the selected method is not implemented in this
build** (`SOPULI-W035`), so that a clean parse does not read as a working
delivery. `IMPLEMENTED` in `sopuli/config/delivery.py` lists the methods this
build serves.

**The published schema leaves every sub-block open** (§9b). The tool leaves an
*unselected* sub-block unjudged on purpose, so `required: ["ttl"]`, a pattern on
it, or `additionalProperties: false` would refuse a file the tool accepts. That is
the direction this document forbids. Closing a sub-block needs a **conditional**
schema: `if` on `method`, `then` the constraints. The condition is not simple,
because `method` is optional and its absence *selects* `vault_wrapped`. Without
that schema, the tool is the stricter of the two, which is the safe direction.

**`notify:` nests here**, not beside `delivery:`, because it is a property of a
delivery, not of a run:

```yaml
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
  notify:
    method: webhook
    webhook:
      url: { env: SOPULI_NOTIFY_WEBHOOK }
      template: "{account} on {target} has a new password waiting"
```

| Key | Meaning |
|---|---|
| `method` | one of `webhook`. Absent means `webhook` |
| `webhook.url` | a MaterialRef (C9), required. The URL it names must be `https://`, except to a loopback host |
| `webhook.template` | the message, required |

**`url` is named rather than written** because a chat incoming-webhook URL embeds
its own credential, so a literal one is a credential in a file people commit. The
URL must also stay hidden wherever the configuration is shown, and the
MaterialRef makes that *structural*: the model holds a location, so there is no
value to redact and no step to remember.

**The URL must be `https://`.** Over plain HTTP its token crosses the network in
clear. `http://` is allowed only to `127.0.0.1`, `::1` or `localhost`, the same
rule as a vault's `addr` (§3a). The file holds only where the URL is, so the
loader cannot see it. A run that notifies resolves the URL before it draws a
password, and refuses it there with a config error. The message gives the
scheme and not the URL. Reasons: [#856](../decisions/log.md#856).

**The template's placeholders are a closed set** — `{account}`, `{target}`,
`{expires_at}` — and every other name is refused **at load**. That is UC-2 §6.1
enforced rather than documented: the channel that notifies may be low-trust and
the channel that carries the secret may not, which covers the password *or
anything that retrieves it*. Three details, each because the obvious
implementation gets it wrong:

- **the closed set is the guard, not a blocklist.** A list of `password` and
  `wrap_token` fails open on `{wrapping_token}` or `{pw}`. `sopuli/config/notify.py`
  keeps such a list only to give a *better message* for the names somebody would
  actually reach for, and says so, because a reader who mistook it for the
  enforcement would be one widening away from a hole;
- **refused at load, not at send**, because a refusal after a password has been
  drawn arrives too late to act on;
- **`{{` is a literal brace**, which is `str.format`'s convention, so a message
  containing one does not meet a refusal about a placeholder nobody wrote.

**The enum holds one value and is not padded out**, which is the opposite call from
`delivery.method` and the difference is real: UC-2 §6.2 *defines* the delivery
methods, so listing only the ones with tickets would be a contract shaped by
project bookkeeping. Nothing defines a set of notify channels — `smtp` and `chat`
are "their own issues if needed" — so inventing two values would publish a
contract nobody has decided.

**The webhook sends.** `account reset-password` posts the rendered message after
the database has confirmed the new password. It needs the `notify` install extra;
a missing client is refused before anything connects (`SOPULI-20003`, exit 9). A
failed post does not fail the run: the password has already changed, so the run
reports it as warning `SOPULI-W026` and somebody tells the person another way.
`config validate` warns about a configured channel only when it cannot send:
its method is not built, or its client is not installed (`SOPULI-W036`).

**`safety.delivery.allowed_methods` restricts the set an estate may use**, and it
is not a key of this block: it is a safety axis, ratcheting by intersection under
§9's merge-policy table, written in a `safety:` block and documented with the rest
of one. A reader who filed it here would look for it in the wrong place.

### What an application entry actually is

It is the statement: *these accounts, in these targets, are mastered by these
secrets, under this policy.* Three things depend on it existing:

- **`check` needs a declared desired state.** Drift is "declared vs. actual". If
  the tool only knows what you typed on the command line, `sopuli creds check`
  with no arguments has nothing to compare.
- **The account→secret mapping is the safety-critical part.** A mistyped
  `--secret` either writes the new password where the app does not read it, or
  rotates the database while the app keeps reading a stale path. Keeping that
  binding in a reviewed file — and refusing to let env or CLI override it — is
  what makes the tool's audit trail mean anything.
- **Fan-out.** One account in eleven PDBs behind one secret is a sentence you
  write once.

---

## 2. Worked example: one application

A fictional but representative estate: Oracle multitenant, one application, one
PDB per tenant across three environments, HashiCorp Vault as master. It needs no
`applications:` section.

```yaml
# yaml-language-server: $schema=./sopuli-config-5.11.schema.json
version: 1

runtime:
  oracle:
    # Optional. Thick mode is required (D3: Native Network Encryption, Oracle
    # 11.2 and `auth: external` all need it); the client is
    # found on PATH unless this points elsewhere.
    client_lib_dir: C:\Oracle\instantclient_23_0

defaults:
  policy: app-standard
  safety:
    max_targets: 1
    confirm_environments: [prod]

vaults:
  vault-dev:
    type: hashicorp
    addr: https://vault-dev.example.com
    mount: kv
    kv_version: 2
    # One token for each store. Without `token:`, every store takes the same
    # one, from --vault-token-file, $SOPULI_VAULT_TOKEN, $VAULT_TOKEN or
    # ~/.vault-token (§3a).
    auth: { method: token, token: { env: SOPULI_VAULT_TOKEN_DEV } }
  vault-test:
    type: hashicorp
    addr: https://vault-test.example.com
    mount: kv
    kv_version: 2
    auth: { method: token, token: { env: SOPULI_VAULT_TOKEN_TEST } }
  vault-prod:
    type: hashicorp
    addr: https://vault.example.com
    mount: kv
    kv_version: 2
    auth: { method: token, token: { env: SOPULI_VAULT_TOKEN_PROD } }

# One explicit target: the CDB root, needed for common-user maintenance.
targets:
  - name: cdb-root-dev
    type: oracle
    environment: dev
    vault: vault-dev
    dsn: "db-dev.example.com:1521/CDBDEV.pdb.example.com"
    admin: { username: C##SOPULI_SVC, auth: prompt }
    oracle: { scope: cdb_root }

# 21 PDB targets, generated: 6 dev + 8 qa + 7 prod. See §4.
target_sets:
  appdb:
    type: oracle
    name: "appdb-{env}-{tenant}"
    dsn: "{host}:{port}/{tenant}{pdb_suffix}.{db_domain}"
    environment: "{env}"
    vault: "{vault}"
    admin: { username: C##SOPULI_SVC, auth: prompt }
    oracle: { scope: pdb, container: "{tenant}{pdb_suffix}" }

    for_each:
      env:
        dev:
          host: db-dev.example.com
          port: 1521
          pdb_suffix: dev
          db_domain: pdb.example.com
          vault: vault-dev
          tenant: [alpha, beta, gamma, delta, epsilon, zeta]
        qa:
          host: db-test.example.com
          port: 1521
          pdb_suffix: qa
          db_domain: pdb.example.com
          vault: vault-test
          tenant: [alpha, beta, gamma, delta, epsilon, zeta, eta, theta]
        prod:
          host: db-prod.example.com
          port: 1521
          pdb_suffix: prod
          db_domain: pdb.example.com
          vault: vault-prod
          tenant: [alpha, beta, gamma, delta, epsilon, zeta, eta]

    # Exceptions, by generated target name. Any key may be patched.
    overrides:
      appdb-qa-delta:
        dsn: "192.0.2.75:1521/deltaqa.legacy.example.com"     # migrated host
      appdb-qa-epsilon:
        dsn: "db-test.example.com:1521/epsilonqa2.pdb.example.com"

groups:
  app-pdbs:  { match: { target_set: appdb } }
  dev-pdbs:  { match: { target_set: appdb, env: dev } }
  prod-pdbs: { match: { target_set: appdb, env: prod } }

policies:
  app-standard:
    password:
      length: 24
      charset: alnum_safe        # A-Za-z0-9 plus _ # - . + = ~
      first_char: alpha
      require: { upper: 1, lower: 1, digit: 1, special: 1 }
    account:
      unlock_if_locked: false

# How a run is invoked, as opposed to what it points at. See §5.
profiles:
  ci:
    output: json
    confirm: false
    safety: { max_targets: 200 }
  scheduled:
    output: jsonl

# ---------------------------------------------------------------------------
# The single application. It names its targets, so it uses `applications:` --
# see "why not the inline form" below.
# ---------------------------------------------------------------------------
applications:
  - name: acme
    targets: { group: app-pdbs }        # the generated PDBs, not the CDB root
    accounts:
      - acme_web_user
      - acme_api_user
      - acme_batch_user
      - acme_integration_user
      - acme_search_user
      - acme_svc_user

    # One JSON document per tenant secret, mapping username -> password.
    secret_template: "tenants/{tenant}#DB_CREDENTIALS/{account}"
    policy: app-standard

    # dev shares one document across every dev PDB rather than one per tenant.
    overrides:
      - where: { env: dev }
        secret_template: "tenants/_shared#DB_CREDENTIALS/{account}"
```

How a run verifies and rotates is set on the command line, not in the file:
`--method`, `--lockout-margin`, `--strategy` and `--max-age-days`. `check`
verifies by `login` unless `--method` says otherwise (`02-oracle-privileges.md`
§2), so an unattended job that must not attempt logins passes `--method hash`.

### Why not the inline form

§1 says one application means no `applications:` wrapper, and this file has one
application. It uses the wrapper anyway, for the reason §1 gives: *needing any of
those keys is the point at which a file moves to the `applications:` form* — and
the key needed here is `targets`.

`cdb-root-dev` is in the estate for common-user maintenance, which is a different
job from this application. The inline form applies to **all** targets by
definition, so it would bind `acme_web_user` to the CDB root as well — and
`{tenant}` cannot even render there, since that target carries no labels. The
file would not load, and if it did it would describe an estate nobody meant.

So the rule is sharper than "one application": **the inline form fits an estate
where every target is that application's.** The moment the estate serves a second
purpose — another application, or personal accounts on a CDB root (UC-2) — the
binding has to say which targets it means, and only `applications:` can.

Commands against it:

```bash
sopuli creds check                                 # everything declared
sopuli creds check  --select env=dev               # all dev PDBs
sopuli creds rotate --select env=dev,tenant=beta
sopuli creds rotate --group prod-pdbs --confirm
sopuli creds apply  --target appdb-qa-delta --account acme_web_user

sopuli creds check --profile scheduled             # same targets, different behaviour
```

Note what the config bought: `sopuli creds check` with no arguments is
meaningful, because `accounts` + `secret_template` + the generated targets say
what *should* be true.

Note also what the last line does **not** do: `--profile scheduled` changes how
the run behaves, not which targets it touches. That distinction is §5.

### The selectors, and the one rule that separates them

The selectors are flags: `--select` for labels, and `--target`, `--account`,
`--group` and `--application` for names. `--app` is an accepted alias for
`--application`. All are repeatable. The `account` verbs take every selector
except `--application`, because a personal account belongs to no application.
`account reset-password`, `suspend` and `expire-password` require
`--account`, and take it once, because each acts on exactly one account.
`lock break` takes none, because it names one lock path (P5).

**They combine as *and*.** `--application acme --select env=dev` is acme's
accounts on dev targets, not their union. An *or* would need a selector
language, and C2 records why this file does not have one — the same reasoning
that keeps `target_sets` to two dimensions.

**An account selector narrows targets too**, by dropping the ones left with no
bindings. That is what keeps the blast radius honest: `--account acme_web_user`
against an estate where three of twenty targets have that account is a run
reaching three targets, and a plan counting twenty would make `max_targets` and
`confirm_environments` answer about work the run is not going to do. It is also
what stops any flag silently meaning nothing on a command that lists targets:
`target list --account acme_web_user` is "the targets where this account lives".

**A name that names nothing is refused; a label that matches nothing is not.**
That asymmetry is the one worth stating, because it looks inconsistent until you
have met the failure it prevents. Labels describe an estate that changes
underneath them, so `--select env=staging` matching no target is a true answer
about today's estate. A name is a claim that a particular thing exists — so a
scheduled `creds rotate --application acme` where somebody renamed the entry to
`acme-web` must not select nothing, do nothing, exit 0, and go on reporting
success for a credential that stopped being rotated. Every other guardrail here
is about doing too much; this one is about doing nothing and saying it went fine.

**The tool refuses a label key that no target carries**, in the file
([#819](../decisions/log.md#819)). A `--select` on the command line is not
checked this way. The rule above is about a label's *value*: no
target has `env: staging` today, and one may tomorrow. A *key* that no target in
the estate has at all can match nothing until somebody adds that label. A group
`match:`, an application or personal-account `targets: { match: … }`, or an
override `where:` written with it would apply nowhere and say nothing. That is
what a typo (`tenent:`) or another word for an account (`user:`) looks like. The
estate is checked after expansion, so a label a target set attaches counts.

Names are checked against the **unfiltered** estate, so a name that exists but
was excluded by another selector is an empty run rather than a misspelling —
those are different mistakes with different fixes.

`--account` is compared by `upper()`, for the reason §4 of
`02-oracle-privileges.md` gives about check 1: the file writes `acme_web_user`
where Oracle stores `ACME_WEB_USER`, and an operator copying a name out of a
database is doing the obvious thing. Target, group and application names are the
tool's own vocabulary and are compared as written.

### One account with different settings

An application entry has no per-account exceptions (C4). `overrides:` patches
settings by target label, never by account. An account that needs its own
`policy`, `oracle` block or anything else goes in an application entry of its
own. Here `acme_batch_user` gets a stricter policy:

```yaml
applications:
  - name: acme
    targets: { group: app-pdbs }
    accounts: [acme_web_user, acme_api_user]
    secret_template: "tenants/{tenant}#DB_CREDENTIALS/{account}"
    policy: app-standard

  - name: acme-batch
    targets: { group: app-pdbs }
    accounts: [acme_batch_user]
    secret_template: "tenants/{tenant}-batch#DB_CREDENTIALS/{account}"
    policy: app-strict
```

Here the second entry has a path of its own, so the account also gets its own
secret document, and so its own promotion (UC-1 §5). It could write to `acme`'s
document instead: two entries may share one, because each account has its own
field in it.

The loader refuses the two shapes that look like a per-account setting, and its
hint says to write a second entry:

- an `accounts:` item that is a mapping, such as
  `{ name: acme_batch_user, policy: app-strict }`;
- an `account` or `accounts` key in `overrides[].where`. `where` matches a whole
  target by its labels, so it cannot single out an account. Where no target has
  that label, the override matches nothing and never applies. Where one does, it
  patches every account on that target. A target label with either name has to
  be renamed to be matched in `where:`.

Reasons: [C4](../decisions/log.md#c4).

---

## 3. Worked example: two applications

The moment a second application has its own secret layout in the same databases,
the inline form cannot express it — one `secret_template` cannot serve two
layouts. Move to `applications:`; nothing else changes.

```yaml
applications:
  - name: acme
    accounts: [acme_web_user, acme_api_user, acme_batch_user]
    targets: { group: prod-pdbs }
    secret_template: "tenants/{tenant}#DB_CREDENTIALS/{account}"
    policy: app-standard
    overrides:
      - where: { env: dev }
        secret_template: "tenants/_shared#DB_CREDENTIALS/{account}"

  - name: reporting
    accounts: [report_reader]
    targets: { group: prod-pdbs }
    secret: "reporting/{env}/db#password"          # one field, not a JSON map
    policy: app-standard

  - name: monitoring
    accounts: ["C##MONITOR"]
    targets: [cdb-root-dev]
    secret: "ops/monitoring/db/common#password"
    policy: app-standard
    oracle:
      container_clause: ALL                        # ALTER USER … CONTAINER=ALL
```

```bash
sopuli creds check                                 # all three applications
sopuli creds rotate --application reporting
sopuli creds rotate --app acme --select env=dev    # --app is an accepted alias
```

### Fields of an application entry

| Key | Meaning |
|---|---|
| `name` | required and unique in the `applications:` form; absent in the inline form — it is what `--application` selects on |
| `accounts` | list of database usernames |
| `targets` | list of target names, `{ group: NAME }`, or `{ match: {...} }`; defaults to all targets |
| `vault` | store name; defaults to the target's vault, then `defaults.vault` |
| `secret` / `secret_template` | SecretRef, literal or templated (§7). Mutually exclusive: one entry uses one of them |
| `policy` | policy name |
| `oracle` | vendor-specific options: `container_clause`, and UC-4's creation attributes `default_tablespace`, `temporary_tablespace` and `quota`. See *`roles:` and the creation attributes* below |
| `roles` | the roles each account of the entry must hold. Optional. See *`roles:` and the creation attributes* below |
| `roles_exact` | `true` revokes the roles the config does not list. Optional, default `false`; refused without `roles` |
| `kubernetes` | what the tool tells Kubernetes after a promotion: the ExternalSecret that reads this entry's documents (`context`, `namespace`, `external_secret`), or the key of an existing Secret that it writes (`context`, `namespace`, `secret`, `key`). Optional. See *`kubernetes:` on an application* below |
| `overrides` | list of `{ where: {labels}, ...keys }` patches applied to matching targets. `where` is required, and the patchable keys are `vault`, `secret`, `secret_template`, `policy`, `oracle` (`container_clause` only), `kubernetes` and `roles` — **not `accounts`**, see §10 |

`where:` matches **labels**, so it reaches generated targets by their dimension
values and explicit ones by the `labels:` they declare. `environment` is a field
rather than a label (§4) and is not matched on.

Every override that matches a target applies, in document order, and a later one
wins key by key. That is what lets a broad rule be narrowed by a later exception
instead of writing every case out separately; it also means two overrides that
both match and both set the same key resolve to the later one, so order is worth
keeping deliberate.

Resolution, once a target is selected — implemented in `sopuli/config/bindings.py`:

| Key | Resolves as |
|---|---|
| `secret` / `secret_template` | the last matching override's, else the entry's. The tokens are then expanded per account and target (§7) |
| `vault` | the ref's own `vault:` prefix if it has one, else the last matching override's, else the entry's, else the target's, else `defaults.vault` |
| `policy` | the last matching override's, else the entry's, else `defaults.policy` |
| `kubernetes` | key by key: each key from the last matching override that sets it, else the entry's. The tokens are then expanded per account and target |
| `roles` | the last matching override's list, else the entry's. The list replaces; it is not merged |

This is the chain the file itself describes. The `SOPULI_*` and command-line
layers above it are P3's and belong to the precedence resolver, not here — a
config file can be read without knowing what environment it will be read in.

### `kubernetes:` on an application

An application in Kubernetes can read its password through External Secrets
Operator (ESO), which copies `current` from the vault into a Kubernetes Secret at
each `refreshInterval` ([kubernetes-eso.md](../scenarios/kubernetes-eso.md)). The `kubernetes:` block
names the ExternalSecret that reads this entry's documents, so that ESO can be
asked to read again as soon as a document is promoted, not up to an hour later
([C18](../decisions/log.md#c18)).

```yaml
applications:
  - name: acme
    targets: { group: app-pdbs }
    accounts: [acme_web_user]
    secret_template: "tenants/{tenant}#DB_CREDENTIALS/{account}"
    kubernetes:
      context: "{env}-cluster"           # a kubeconfig context, always named
      namespace: "acme-{tenant}"
      external_secret: acme-db
    overrides:
      - where: { tenant: gamma }         # gamma's application runs on another cluster
        kubernetes: { context: test-b-cluster }
```

A site without ESO names the key of an existing Secret instead, and the tool
writes `current` into it ([C19](../decisions/log.md#c19)):

```yaml
    kubernetes:
      context: prod-cluster
      namespace: acme
      secret: acme-db                    # must already exist
      key: DB_PASSWORD                   # holds the password alone
```

| Key | Meaning |
|---|---|
| `context` | the kubeconfig context, as `kubectl config get-contexts` lists it. The kubeconfig's current context is never used |
| `namespace` | the namespace of the ExternalSecret or the Secret |
| `external_secret` | the ExternalSecret's name |
| `secret` | the Secret's name, where there is no ESO |
| `key` | the key of the Secret's `data` that holds the password alone. A key that holds a connection string or a properties file is not supported |

Each value may hold §7's tokens. `overrides:` patch the block key by key, so an
override can change only the context for some targets. Once the entry and the
overrides that match a target set any key, `context` and `namespace` are
required, and either `external_secret` or both `secret` and `key`. A config
that sets only some is refused when the file is read, because the tool must
reach the exact cluster, namespace and object. A block that names both an
ExternalSecret and a Secret is refused: ESO owns the Secret it writes, and
would put its own value back at its next refresh. Because overrides patch key
by key, an override cannot turn the entry's ExternalSecret into a Secret. The
block also needs a secret ref, because the Kubernetes step follows a promotion
of the document the ref names.

After expansion, `namespace` must be a DNS-1123 label, and `external_secret`
and `secret` DNS-1123 subdomains, the names Kubernetes accepts: lowercase
letters, digits and `-` (and `.` between the parts of a name). `{account}`
rarely fits, because an account name usually has `_`. A `key` may hold
letters, digits, `-`, `_` and `.`, so `{account}` fits there, but it may not be
`.` or `..` or start with `..`. A context may be
any printable name that does not start with `-` or start or end with a space.

One key of one Secret holds one password. Bindings that share a password, such
as one account on several targets with no target label in its ref, may name
the same key. Two bindings that name it with two passwords are refused when the
file is read, because each promotion would overwrite the other's. A Secret
with the same context, namespace and name as an ExternalSecret that another
entry names is refused too: ESO writes a Secret named after its ExternalSecret
unless its manifest says otherwise, and would undo the tool's write.

A refusal about the block as a whole, such as a missing key, names the target
and points at the first block that applies to it, the entry's or an override's.

The context sits on the application, not on the target. One database can serve
tenants whose applications run on different clusters, and only the application
entry knows where its application runs.

After `creds apply` or `creds rotate` promotes a document, a rollback with
`--source previous` included, the tool runs
`kubectl annotate externalsecret <name> force-sync=<time> --overwrite`, with
`--context=` and `--namespace=` from the block, once for each ExternalSecret
(UC-1 §5, #1706). `kubectl` comes from an absolute `PATH` entry, never from the
current directory, and uses the operator's own kubeconfig, so the tool needs no
cluster credential. The kubeconfig needs `get` and `patch` on the named
ExternalSecrets ([kubernetes-eso.md](../scenarios/kubernetes-eso.md) §5). A failure is `SOPULI-W078`,
and the exit code does not change. `--dry-run` lists each ExternalSecret under the plan, and
`config show --resolved` shows it beside each binding.

With `secret` and `key`, the tool sets that key of the Secret to the
document's `current` after the promotion instead, with `kubectl get` and
`kubectl replace`, the Secret on stdin (UC-1 §5, C19). It never creates the
Secret or the key, and it writes only a key that is empty or holds the
account's `current` or `previous`. The kubeconfig needs `get` and `update` on
the named Secrets. A key that was not written is `SOPULI-W079`, and the run
exits 4. `--dry-run` lists each key under the plan, and `config show
--resolved` shows it beside each binding.

The tool looks for `kubectl` while it builds the plan, where a selected
binding has the block (#1711). If it is not on `PATH`, a run that would write
a Secret's key is refused with exit 5, before any database or vault change. A
`--dry-run`, or a run that would only ask ESO to refresh, gets
`SOPULI-W080` instead, and goes on.

The block was added in config schema 5.5 (#1705), and `secret` and `key` in
5.6 (#1704).

### `roles:` and the creation attributes

`sopuli user apply` (UC-4, [#1742](../decisions/log.md#1742)) reads these keys.
They were added in config schema 5.7 (#1744). They belong to an entry and never
to one account: an account that needs other roles or other attributes goes in an
entry of its own (C4).

| Key | On | Meaning |
|---|---|---|
| `roles` | an application entry, an override, a `personal_accounts:` entry | the roles each account must hold. A name is compared by `upper()`, and a role written twice is refused. On an override the list replaces the entry's |
| `roles_exact` | an application entry, a `personal_accounts:` entry; not an override | `true` revokes the roles the config does not list (UC-4 §4). Default `false`. Refused without a non-empty `roles` |
| `oracle.default_tablespace`, `oracle.temporary_tablespace` | an application entry, a `personal_accounts:` entry | the tablespaces of an account `user apply` creates or changes |
| `oracle.quota` | the same | a mapping of tablespace to limit: `unlimited`, or digits with an optional `K`, `M`, `G` or `T`, such as `500M`. Case does not matter. A limit is text, so `100` is written `"100"` |
| `mariadb.plugin` | an application entry, a `personal_accounts:` entry that names its `accounts:` | the authentication plugin of a MariaDB account `user apply` creates: `mysql_native_password` or `ed25519`. No default, so a MariaDB create without it is refused at plan time. On an entry declared by `role:` or `profile:`, which creates no account, it is refused when the file loads. An existing account's plugin is never changed (UC-4 §7.4). Added in config schema 5.8 for an application entry (#1788), and in 5.9 for a personal entry (#1789) |
| `mssql.databases` | an application entry, a `personal_accounts:` entry | the databases where `user apply` gives a SQL Server login a user, and grants each declared role, in order; the first is the login's default database. Required where `roles` is set on a SQL Server target. A name with a `.` is refused, and so are a name that starts or ends with a space and a name listed twice by `upper()` (UC-4 §7.5). Added in config schema 5.10 for an application entry (#1794), and in 5.11 for a personal entry (#1795) |
| `mssql.check_policy`, `mssql.check_expiration` | an application entry, a `personal_accounts:` entry that names its `accounts:` | the policy flags of a login `user apply` creates, and that every run compares an existing login's flags with. Default policy on, expiration off; expiration on with the policy off is refused (UC-4 §7.5). Added in config schema 5.10 for an application entry (#1794), and in 5.11 for a personal entry (#1795) |

`roles` may sit on a `personal_accounts:` entry that declares its accounts by
`profile:` or `role:`. The `oracle:` block of a personal entry takes the three
attributes and no `container_clause`, and an override's `oracle:` block takes
`container_clause` only.

The three attributes are refused when the file loads if the entry binds a target
of another product, as `container_clause` is, and so are `mariadb.plugin` on a
target that is not MariaDB and the `mssql:` block on a target that is not SQL
Server. `roles` and `roles_exact` load on
Oracle, PostgreSQL, MySQL, MariaDB and SQL Server targets, where `user apply` is
built for both kinds of entry. On MySQL a role is an account, so each role names its host, as
`acme_read_role@%`, and a bare name is refused when the file loads, as a
`role:` rule's is. A MariaDB role has no host, so it is named alone, and one
written with an `@` is refused when the file loads (UC-4 §7.4). On an entry
declared by `role:` or `profile:`, `mssql.check_policy` and
`mssql.check_expiration` are refused when the file loads: the logins a
predicate admits keep their flags (UC-4 §7.5). A product's keys load once its `user apply` is built. An override may not set
`roles: []`, because the entry's `roles_exact` would then revoke every role.
The inline form takes `roles` and `roles_exact` at the top level.
`config validate` does not check that a role or a tablespace exists: `user apply`
does, at plan time, as UC-4 §4 says.

---

## 3a. The estate: vaults, targets, groups

§2 shows these in use; this says what the fields are. Implemented in
`sopuli/config/vaults.py`, `targets.py`, `target_sets.py` and `groups.py`.

### `vaults:` — a mapping of name to store

| Key | Meaning |
|---|---|
| `type` | **required** — the backend: `hashicorp`, `oci`, `file` (P2). AWS and Azure are listed there as "later" and are refused until they exist. `keyring` was removed ([#1373](../decisions/log.md#1373)) and is refused with a message that says so; the OS keyring holds the tool's own credentials instead (§3a). A declared type is validated here and *resolved* to a client only when something connects — see below (ADR-006) |
| `addr` | backend address, where the backend has one. For `hashicorp`, must be `https://`, except to a loopback host — see *Plain HTTP* below. For `file`, the path of the store's file, and **required** there from some layer. It must be absolute or start with `~`: a relative path would name another file from another working directory, and a missing file is an empty store. Refused on an `oci` store |
| `mount` | KV mount point (HashiCorp). Refused on an `oci` or `file` store |
| `kv_version` | `1` or `2` — different backends with different capabilities, not a version to branch on casually (P2). Refused on an `oci` or `file` store |
| `namespace` | HashiCorp Enterprise namespace, sent as the `X-Vault-Namespace` header. Absent means no namespace. Refused on an `oci` or `file` store |
| `identity` | `file` only, and **required** there: a MaterialRef, `{ file: PATH }` or `{ env: NAME }`, naming the age identity that decrypts the store: one X25519 secret key, as `age-keygen` writes it. The store refuses a passphrase-protected identity, because it would need a prompt, and a plugin identity (`AGE-PLUGIN-…`), because it needs the plugin's own program |
| `recipients` | `file` only: a list of age recipients (lower case, `age1…`) the store is encrypted to, besides the identity's own key, which is always a recipient so that the next run can read what this one wrote. Absent means the identity's key alone. A value that is not an `age1…` recipient, an SSH key among them, is refused when the file is read, without being repeated, in case it is a secret key pasted by mistake. This build encrypts to X25519 recipients only, as `age-keygen -y` prints them: a plugin (`age1yubikey1…`) or post-quantum (`age1pq1…`) recipient passes the config check and is refused when the store opens |
| `max_versions` | `file` only: how many versions of each path the store keeps, at least 1. `1` keeps only the current version. Absent means 10 |
| `vault_id`, `compartment_id`, `key_id` | `oci` only, and **required** there: the vault's OCID, the compartment new secrets are created in, and the KMS key that encrypts them. The tool creates secrets, and OCI's `CreateSecret` needs all three. They are not credentials, so they are plain strings. Refused on any other store, and no `defaults:` block or profile may change them: a different value is a second store |
| `region` | `oci` only. Absent means the region the auth method supplies: the config-file profile's, or the instance metadata's. No layer may change it, for the same reason |
| `timeout_s` | request timeout against this store, in seconds. Absent means the backend's own default; for `hashicorp` that is `DEFAULT_TIMEOUT_S` in `sopuli/store/hashicorp/_transport.py`. On `oci` it also bounds each wait for a secret to be ready again, after a write and before one (§7), and absent means 120 seconds for each wait. OCI keeps a secret busy for about 20 seconds after a write, so a value under about 30 makes writes fail. There is no unlimited value, because the advisory lock is held while a request is outstanding. Refused on a `file` store, which makes no requests |
| `merge_patch` | HashiCorp KV v2 only, and refused on any other store. `false` turns the server-side merge patch off, so a write goes straight to read-modify-write under compare-and-set (§7). Absent means `true`. Set it when a proxy or WAF in front of Vault blocks the PATCH method — see §7 |
| `tls` | `{ ca_file, ca_path, client_cert, client_key, server_name, verify }` (ADR-005) — see below. Refused on an `oci` store, whose SDK verifies TLS itself, and on a `file` store, which opens no connection |
| `auth` | how to authenticate, and where the material comes from — see below. Refused on a `file` store, which its `identity` opens |
| `non_production` | marks a store that must never master a `prod` target (§10). Absent means production |
| `locking` | `required` (default) or `advisory-only` — whether this store can hold P5's advisory lock. See below |

#### `tls:` — transport verification (ADR-005)

`ca_file` / `ca_path` name a CA bundle; `client_cert` / `client_key` are for
mutual TLS; `server_name` overrides SNI, for a store reached by an address that
does not match the certificate (an SSH tunnel, a load balancer by IP). All four
are plain paths or strings, not MaterialRefs — none of them is a credential.

`verify` (default `true`) is the one field here that is not ordinary config: it
falls under P3's safety ratchet, so the *resolved* value is the strictest across
every layer, and no higher-precedence source can turn verification off once a
lower one has it on. A run with verification disabled emits a warning
diagnostic into the run document, so the weakening is visible in the audit
trail and not only in the config file. `VAULT_SKIP_VERIFY` (§6) is read and
refused with a config error rather than silently ignored — this is the one
environment variable in the honoured-third-party list that the tool does not
honour, precisely because it would otherwise bypass the ratchet from outside
the config it governs.

#### Plain HTTP — refused off loopback

A HashiCorp store's address must be `https://`. Over plain HTTP everything the
tool sends to it crosses the network in clear: the token, an AppRole `secret_id`, a
userpass password, every password it writes, and the plaintext it sends to
`sys/wrapping/wrap`. `http://` is allowed only when the host is `127.0.0.1`,
`::1` or `localhost`, because a loopback address never leaves the machine. The
tier-1 stack and a local Vault agent use one. The host is compared whole, so
`localhost.example.com` is not loopback. Another scheme, or none, is refused
too. A `file` store reads `addr` as a path, so the rule does not apply to it.

The address is checked when the file is read, after every layer is merged, so an
`addr` from the file, a profile, `defaults.vaults`, `VAULT_ADDR`,
`SOPULI_VAULT_ADDR` or `--vault-addr` is refused the same way. The message names
the layer that set it, and not the address, because an address can carry
userinfo. There is no setting to waive the refusal: a site that runs Vault on
plain HTTP inside its own network has to add TLS first.
`delivery.notify.webhook.url` follows the same rule (§1). Reasons:
[#856](../decisions/log.md#856).

#### A user name or password in the address — refused

An address may not hold a user name or password, as in
`https://ops:token@proxy.example.com`. Vault does not read credentials from its
address, so one there is a proxy credential or a mistake, and `config show`
prints the address. A proxy that needs a credential reads it from `HTTPS_PROXY`.

The check finds everything before the last `@`, after the scheme, so a password
that holds `/`, `?` or `#` is found too. It applies to every store type, so a
`file` store's path may not hold an `@` either. It is made when the file is
read, on every layer, including one that lost, because the resolved setting
keeps every layer's value. An
`addr` from the file, a profile, `defaults.vaults`, `SOPULI_VAULT_ADDR`,
`SOPULI_VAULT__<STORE>__ADDR` or `--vault-addr` is refused, and the message
names the layer, not the address. `VAULT_ADDR` is another tool's variable, so
it warns with `SOPULI-W057` instead (§6). Where its one `@` ends the host part
of a URL with a host after it, the run drops the user name and password and
keeps the rest of the address. Otherwise the `@` may be part of a path, a query
or another host, and cutting there could send the token somewhere else, so the
variable is not applied. Reasons: [#891](../decisions/log.md#891).

`type` is the only key every store needs. The rest depend on the backend: a
`file` store's `addr` is a path, and an `oci` store requires `vault_id`,
`compartment_id` and `key_id`. Demanding a HashiCorp shape of every entry would
be exactly the top-level vendor bias P1 forbids. An `oci` store refuses the keys
only HashiCorp reads (`addr`, `mount`, `kv_version`, `namespace`, `merge_patch`,
`tls`) and HashiCorp's auth methods (`token`, `approle`, `kubernetes`, `oidc`,
`userpass`) when the file is read. A HashiCorp store refuses the OCI keys.

A `file` store reads `addr`, its path, `identity`, `recipients` and
`max_versions` ([#1415](../decisions/log.md#1415)). It refuses the other
HashiCorp keys, `timeout_s`, `tls:` and any `auth:` block, from any layer, and the OCI
keys. The three `file` keys are refused on every other store, and no
`defaults:` block or profile may change them, because each says how the one
file is written. An identity that differs by machine is written as
`identity: { env: NAME }`. HashiCorp's own variables, such as `VAULT_ADDR`,
are not applied to a `file` store, which would otherwise take a URL as its
path; the run warns with `SOPULI-W038`, as for an OCI store. The store has no
compare-and-set, so a command that changes it needs `locking: advisory-only`
on it, and every run that opens one warns with `SOPULI-W070`: it is for local
development and CI, not for production. It needs `sopuli-dba[file]`.
A write makes a temporary file, `.sopuli-<16 hex>.tmp`, beside the store's file
and then replaces the file with it. A run that is killed between the two leaves
the temporary file behind, and so does a failed replace that cannot remove it.
`doctor` lists each one older than ten minutes with
`SOPULI-W071`, and removes none, because a younger one may be another run's
write in progress (#1430).

#### A declared backend that is not installed (ADR-006)

A backend's client is an install extra (P2, D9): `sopuli-dba[oci]` brings the OCI
SDK, `sopuli-dba[hashicorp]` brings `httpx`, and the base install brings neither.
So `type: oci` is a perfectly ordinary thing to write on a machine that cannot
reach OCI, and the file has to keep meaning the same thing on both.

It does, because **declaring a store is config and reaching one is not.** Every
rule in §10 that touches a `vaults:` entry — unknown keys, the MaterialRef
grammar, `non_production` against a `prod` target, `locking.break_expired`
against `advisory-only` — is decided from the file. None of them needs the
client. A config naming eleven backends therefore loads, validates and prints
with none of them installed, and `config show --resolved`, `target list` and
`config validate` all work.

What changes is where it stops:

| Moment | With the backend missing |
|---|---|
| load, `config validate`, `config show`, `target list` | works. `config validate` adds a **warning** (§9, §10), and exits 0 |
| any command that resolves the store to a client | **error**, `error.category: "config"`, code `SOPULI-20001`, exit 9 (`03-json-output.md` §3). A `type` this build has no module for, which no type is today, is `SOPULI-20005` instead, whether or not its client is installed. Its message has no install line, because installing nothing fixes it |
| `sopuli doctor` | **failure**. Its question is "can I reach my vaults", and this is a no |

```
$ sopuli creds check
sopuli: vault "vault-prod" declares type "hashicorp", but that backend is not installed
  hint: install it with:  pip install "sopuli-dba[hashicorp]", or after a pipx install:  pipx runpip sopuli-dba install "sopuli-dba[hashicorp]"
exit 9
```

The message names the extra rather than the import that failed, because the
extra is what the operator can act on. It is a config-category error under
invariant 4's rule — a command that needs something unavailable fails at plan
time, naming what is missing, rather than partway through a rotation.

#### `vault:` names a store; `vaults:` describes one (C13, decided)

**`vault:` is always the name of a store and never a block** — under `defaults:`,
in a profile, on a target, on an application, in an `overrides:` patch, and as a
SecretRef's `[<vault>:]` prefix. `SOPULI_VAULT` overrides that name.

Settings *of* a store are reached by naming it, under `vaults:`. `defaults:` and
a profile may each carry a `vaults:` block whose entries are **partial** — they
patch a store declared at the top level rather than declaring one:

```yaml
defaults:
  vault: vault-dev              # which store, by name
  vaults:
    vault-dev:
      addr: https://vault-dev.example.com   # something about that store
```

This is the environment table's shape written in the file: §6 already has
`SOPULI_VAULT` for the default store's *name* and
`SOPULI_VAULT__VAULT_DEV__ADDR` for one setting of one named store, so the two
sides of the config address a store the same way. It also keeps every layer
of P3 stating which store it is talking about, which the alternative — a key
meaning "whichever store is active" — could not: auth written for dev would
follow a changed `vault:` to prod without anything in the file having changed.

**Which layer wins is P3's answer, and it is not the same in both positions.** A
top-level `vaults:` entry is layer 4 and `defaults.vaults:` is layer 5, so a
`defaults:` block **supplies keys the declaration did not write** rather than
replacing ones it did — the word "patch" reads the other way and is right only
for a profile, which is layer 3 and above the declaration.

The one exception is `tls.verify`, which is under the safety ratchet: there the
safest layer wins whichever it is, so a `verify: true` written anywhere holds
against a `verify: false` written anywhere else, and the request that lost is
reported as a warning naming both ends, `SOPULI-W039` (invariant 10).

`auth:` is **replaced whole** and `tls:` is **merged key by key**. Not an
inconsistency: an `auth:` block's keys are only meaningful together with a
`method`, so a key-by-key merge produces credentials nobody wrote — `method:
approle` carrying a leftover `token:` authenticates as nobody. A `tls:` block's
keys are independent facts about one connection, and one of them is a guardrail,
so replacing the block whole would let a layer mentioning only `ca_file` drop a
`verify: true` it never spoke about.

§5 has the profile case and the keys a profile may patch.
`sopuli/config/vault_layers.py` merges the layers the file supplies (the
declaration, `defaults:` and the active profile's block) in one pass, so that
`tls.verify` ratchets across all of them at once.

### `locking:` — on a store, and as a block

P5's advisory lock lives in the vault, keyed on the secret path being mutated
(Q2). Two keys configure it, and they are one decision seen from
two ends.

**On a store**, `locking:` says whether that store can hold a real lock:

```yaml
vaults:
  legacy-kv:
    type: hashicorp
    mount: secret
    kv_version: 1
    locking: advisory-only      # default: required
```

A lock needs compare-and-set. P2's capability table gives `cas` to KV v2 and,
through ETags, to OCI; KV v1 has none, and neither has the `file` backend.
Everywhere else a
missing store capability is emulated in the payload — but "not atomic" is exactly
what CAS is for, so there is nothing to emulate, and under the default a mutating
command **refuses** on a store that cannot lock, with `error.category: capability`
naming this key. `advisory-only` is the operator saying they know: the record is
still written, every run emits a warning diagnostic so the weakening reaches each
run's audit trail rather than only the config file, and the run document reports
`lock.mode: none`. The documented remedy is `vault kv enable-versioning`, which
is in place on an existing mount. The `file` backend does not attempt
`flock`: it is meant for non-production use, and one rule is worth more here
than a marginally stronger local mutex. Before it replaces its file, it
compares the file's hash with the hash of what it read, and refuses if they
differ. That turns most lost writes into refusals, and is not a lock
([#1415](../decisions/log.md#1415)).

**As a block**, under `defaults:` or in a profile:

```yaml
defaults:
  locking:
    break_expired: true         # default: off
```

`sopuli lock break` is the attended form of the same act, and the two are
deliberately different mechanisms: this key is a standing permission for a runner
with nobody watching, and the verb is a person naming one path. They emit the same
warning code, because it is the same event.

`break_expired` lets an unattended runner take over a lock that is past
`expires_at` plus a 60-second clock-skew margin. Breaking one is otherwise not
self-service — the holder may be a colleague mid-rotation rather than a process
that died — and what makes automatic takeover safe enough to exist is the fence:
the takeover write bumps the vault's version, so the run that was broken
discovers it at its next check and stops before its next `ALTER USER`.

Which is why **the two may not be combined**: `break_expired: true` beside any
store marked `advisory-only` is refused when the config is read. Without CAS
there is no fence, and unattended breaking without a fence is the recipe for two
runners applying different passwords to different targets, each believing it
holds the lock.

Both are config-only, per invariant 10 — no flag and no environment variable. A
store's key could not be anything else, and `break_expired` is deliberately the
same: a flag that unblocks a stuck run at 17:00 on a Friday is the one thing
nobody would remove afterwards.

### `auth:` — the method, and where its material lives

Implemented in `sopuli/config/auth.py`, which is also where the target `admin:`
grammar lives: the two positions share a grammar and not a vocabulary.

An `auth:` block is `{ method: NAME, ...the keys that method takes }`. Where a
method needs nothing else it may be written as the bare method name —
`auth: token` is sugar for `auth: { method: token }`. A method that needs material
may **not**: there is nowhere in a scalar to say where the material comes from.

| `method` | Its keys |
|---|---|
| `token` | `token` (optional — without it, `--vault-token-file PATH`, then `$SOPULI_VAULT_TOKEN`, then `$VAULT_TOKEN`, then `~/.vault-token`) |
| `approle` | `role_id`, `secret_id`, and optionally `mount` |
| `kubernetes` | `role`, `jwt`, and optionally `mount` |
| `oidc` | optionally `role` and `mount` |
| `userpass` | `username`, `password`, and optionally `mount` |
| `instance_principal`, `resource_principal` | none |
| `config_file`, `session_token` | optionally `profile` |

**A HashiCorp store can perform** `token`, `approle`, `kubernetes` and
`userpass`. `oidc` parses and is refused at plan time
with a message saying *not implemented yet* rather than *unsupported* — ADR-005
records why the gap is small: the hard part is the browser launch, the local
callback listener and the `state`/`nonce` handling, which is CLI work that no
Python client provides. The four OCI methods parse here too, because §3a is one
grammar with two vocabularies, and are refused against a HashiCorp store with a
message saying they authenticate to a different vendor.

**An OCI store can perform** all four OCI methods:

- `config_file` signs with the user's API key, from a profile in the OCI config
  file. An OCI store with no `auth:` block uses it with the profile `DEFAULT`,
  as the OCI CLI does.
- `session_token` signs with the session that `oci session authenticate` wrote
  into a profile. A profile with no `security_token_file` is refused, with a
  hint to create the session. The tool reads the token once, when it opens the
  store. A session lasts an hour unless it is refreshed, so run
  `oci session refresh` before a long run; a session that expires during a run
  makes the next request fail.
- `instance_principal` and `resource_principal` sign as the OCI instance or
  function the tool runs on, and take the region from it. Elsewhere they are
  refused as an authentication failure, exit 6.

The config file is `~/.oci/config`, or the one `OCI_CONFIG_FILE` names. That is
the OCI SDK's variable; the OCI CLI's `OCI_CLI_CONFIG_FILE` is not read. The
store's `region`, when set, replaces the region any method supplies.

A key belongs to the method that uses it: `role_id` under `method: token` is an
error naming the method in force, because it is a leftover from an edit that
changed the method rather than a typo. `mount` here is the **auth** mount, not the
KV `mount:` on the vault itself, and it defaults to the method's own name.

### MaterialRef — where auth material comes from

Everything secret-bearing above — `token`, `role_id`, `secret_id`, `jwt`,
`password` — is a **MaterialRef**: a one-key mapping, exactly one of `env`,
`file` or `keyring`.

```yaml
vaults:
  vault-prod:
    type: hashicorp
    addr: https://vault.example.com
    auth:
      method: approle
      mount: approle                                   # optional
      role_id:   { env: SOPULI_VAULT_ROLE_ID }
      secret_id: { file: /run/secrets/vault_secret_id }

  vault-dev:
    type: hashicorp
    addr: https://vault-dev.example.com
    auth: { method: token, token: { file: ~/.vault-token } }

  vault-oci:
    type: oci
    vault_id:       ocid1.vault.oc1.eu-frankfurt-1.exampleuniqueid
    compartment_id: ocid1.compartment.oc1..exampleuniqueid
    key_id:         ocid1.key.oc1.eu-frankfurt-1.exampleuniqueid
    auth: config_file
```

This is **not** a SecretRef (§7). A SecretRef addresses a value *in* a vault; this
is what you need before you have a vault, and the two are named differently so
that the chicken-and-egg stays visible instead of being papered over by one word
meaning both.

The one-key shape is preferred over an `_env` / `_file` suffix convention because
it makes P2's constraint **structural**: there is no slot for an inline string, so
"auth material is never written to the config file in plaintext" is enforced by
the shape rather than by a validation rule someone has to remember to write. A
string where a MaterialRef belongs is refused with a message that says so, rather
than as a type complaint.

A token *helper* (`command:`) is deliberately absent. Shelling out from a
credential tool deserves its own decision, and Vault's own helper is the only real
use.

Two properties follow from the shape and are worth stating, because they are the
reason for it:

- **A source chain stays inside one method.** `method: token` falls through
  `--vault-token-file PATH` → `$SOPULI_VAULT_TOKEN` → `$VAULT_TOKEN` →
  `~/.vault-token`, and stops there. It never falls through to another method,
  such as AppRole: that would make an authentication failure impossible to
  explain. The `SOPULI_` variable is in the chain because §6 ranks
  every honoured third-party variable below its `SOPULI_*` equivalent — one
  order, stated in one place, rather than a second one implied here.
- **The flag takes a path, and `--vault-token` is refused**
  ([ADR-007](../decisions/adr-007-vault-token-flag.md)). A token as a
  command-line *value* is visible in `ps` and in the Windows process list, which
  invariant 1 forbids without qualification — and the vault-ref escape in P5's
  wording cannot apply here, because a ref is resolved *by* an authenticated
  store. So the command line names the location, exactly as `token: { file: … }`
  does in the file, and `--vault-token` is declared only so that somebody who
  types what Vault's own CLI takes gets an explanation instead of "no such
  option". Accepting it silently would be worse than either: a run that looks
  like it accounted for authentication and did not. The refusal exits 2 and names
  all four working sources, not only the file form — a CI job that cannot write a
  token to disk already has `SOPULI_VAULT_TOKEN`. This chain, and not the settings
  resolver, is where the flag merges: the flag has no per-store key to layer
  against, and half a chain in the registry would be a second resolver for one
  question.
- **A `file:` MaterialRef is not permission-checked**, unlike the config file
  itself. P4 guards `sopuli.yaml` because the tool chose where it lives and reads
  it on every invocation; `/run/secrets/…` belongs to whatever mounted it, and a
  Kubernetes projected token arrives mode 0644. Refusing to read it would break a
  method P2 lists, so the asymmetry is deliberate rather than an oversight.
  **`--vault-token-file` is the one exception**: it is a bearer token at a path
  the operator typed for *this* run, so it gets P4's check and refuses when
  anyone else can reach the file — the same reasoning P4 itself gives, that the
  person reading the message is the one who can fix it, here, now. The file is
  opened once and checked before it is read, so a refused token never enters the
  process. On POSIX the check reads that descriptor's mode; on Windows it reads
  the file's ACL by path, as it does for the config file. The
  `~/.vault-token` fallback stays unchecked with the config form: it is Vault's
  own file, written 0600 by `vault login`, and refusing the file another tool
  just wrote would refuse the bootstrap ADR-007 names as the answer for a human
  at a terminal.
- **Exactly one trailing newline is stripped**, and nothing else. Vault's own CLI
  writes `~/.vault-token` without one and every editor adds one, and a token
  carrying a trailing newline fails with a 403 that mentions no whitespace.
  Leading whitespace survives, because in a secret it is somebody's real secret. The file is read as
  bytes rather than text for the same reason: text mode would rewrite a carriage
  return inside a value and the symptom would be a credential that authenticates
  nowhere while the file on disk looks right.
- **`keyring:` names an entry in the OS keyring** (#1417): Windows Credential
  Manager, the macOS Keychain, or the Secret Service or KWallet on Linux. The service is
  always `sopuli` and the value is the entry's user name, so
  `token: { keyring: vault-dev }` reads the entry `sopuli/vault-dev`. The tool
  decides how entries are named, and the config names only the entry. It needs
  the `sopuli-dba[keyring]` extra. Only an OS keyring counts: a backend that
  holds nothing, or one that writes a plaintext file such as `keyrings.alt`'s,
  is refused rather than read. A missing entry, a locked keyring, or a session
  with no keyring at all is an error, `config` and exit 9, that names the entry
  and the backend, as an unset `env:` variable is. It never falls back to
  another source. A scheduled run on a Linux server usually has no keyring,
  because the Secret Service needs a desktop session; use `env:` or `file:`
  there. A Windows scheduled task reads the entries of the user it runs as,
  and no others: run it as the user who wrote the entry. Measured on
  Windows 11 (10.0.26300) with a local account, such a task read the entry
  whether the user was signed in or not, both with its password stored and
  with "Do not store password" (S4U). A task run as `SYSTEM` found no entry.
  A domain account was not measured. `sopuli keyring set NAME` writes an entry, from stdin or a prompt
  asked twice, and `sopuli keyring delete NAME` removes one. Both need no
  config, so a new machine can store its credential before the config can
  authenticate; when a config is loaded and names no such entry, the output
  says so. Writing the value an entry already holds reports `unchanged`, and
  replacing a different value needs `--replace` (exit 8 without it).
- **Identity is inline, proof is not.** `role`, `username`, `profile` and `mount`
  name *who* rather than prove it, so they are written as they are. `role_id` is
  arguably an identifier too, and is a MaterialRef anyway: carving out one field
  that may be inline sets a precedent to be re-litigated for every method added
  later.

### `targets:` — a list of endpoints

The same field set describes a `target_sets:` template, which is why one reader
builds both: a field an explicit target has and a generated one does not would be
something the estate can express and the set silently cannot.

| Key | Meaning |
|---|---|
| `name` | **required, unique** — what `--target` selects on. In a target set this is the *name template* |
| `type` | **required** — the driver selector (P1): `oracle`, `postgresql`, `mysql`, `mariadb` or `mssql`. Any other value is refused while the file is being written, not at the first connection. UC-5's `report` commands run against every type. `doctor` connects to an `mssql` target and reports the instance, and UC-1's and UC-2's commands run against it, `creds check` on a Linux host only (see `mssql:` below). `doctor` connects to a `mariadb` target and reports the server, and UC-1's `creds generate`, `apply`, `check`, `rotate`, `status` and `finish-rollover` and UC-2's commands run against it. `doctor` connects to a `mysql` target and reports the server, and UC-1's commands and UC-2's commands run against it. `doctor` connects to a `postgresql` target and reports the cluster, and UC-1's commands (`creds generate`, `apply`, `check`, `rotate`, `status` and `finish-rollover`) run against it. `creds check` logs in as the role, and `creds apply` and `rotate` set a password with a verifier computed on the client. UC-2's commands (`account list`, `reset-password`, `suspend` and `expire-password`) run against it too, and what a cluster lacks is refused at plan time by capability |
| `dsn` | **required** — Oracle: `host:port/service`, a TNS alias or a connect descriptor, never with `user/password@` in front. PostgreSQL, MySQL, MariaDB and SQL Server: `host:port`. See below |
| `environment` | first-class rather than a label, because safety rules key on it (§4). Not overridable from the environment (§6) |
| `vault` | which store masters passwords here |
| `admin` | `{ username, auth }` — the credential that reaches the database. There is no password field, and there will not be one (P2). See below |
| `oracle` | `{ scope, container }` — **not** an application's `oracle:` block. Both are assertions about the database rather than settings on it, and both are optional. Only on an Oracle target. See below |
| `postgres` | `{ database, sslmode, sslrootcert }` — how the tool connects to a PostgreSQL cluster. Only on a PostgreSQL target. See below |
| `mysql` | `{ ssl_mode, ssl_ca }` — how the tool connects to a MySQL server. Only on a MySQL target. See below |
| `mariadb` | `{ ssl_mode, ssl_ca }` — how the tool connects to a MariaDB server, with the same keys as `mysql`. Only on a MariaDB target. See below |
| `mssql` | `{ encrypt, trust_server_certificate, host_name_in_certificate, server_certificate }` — how the tool connects to a SQL Server instance. Only on a SQL Server target. See below |
| `labels` | free labels for selection (C8). A generated target gets its dimension values as labels automatically |
| `safety` | a `safety:` block (§9) |

A block that is present and empty — `oracle: {}`, `admin: {}` — is an error.
Absent and empty mean the same thing to the tool, so the difference between them
is a sentence somebody started and did not finish.

`type`, `oracle.scope`, `postgres.sslmode`, `mysql.ssl_mode` and `admin.auth.method` are closed sets. A free string
there means `scope: cdb-root` loads happily and the tool then operates in a
different container from the one that was meant — and this file is the whitelist
(invariant 5). Widening a set is a one-line change once the reference names the
new value.

### `admin:` — the credential that reaches the database

The bootstrap problem P2 states: the DBA credential the tool uses is itself a
secret, and it cannot come from the vault the tool has not authenticated to yet.
So `admin.auth` names one of P2's sources, **in its order of preference**,
in the same grammar as a vault's `auth:` (§3a) and with its own vocabulary.

| `method` | Its keys | |
|---|---|---|
| `external` | none | a wallet / secure external password store, Kerberos, OS auth |
| `vault` | `secret` | a vault authenticated by machine identity, not by a password |
| `prompt` | none | interactive |
| `keyring` | `entry` | an entry under the service `sopuli` in the OS keyring, read as a `keyring:` MaterialRef is (§3a) |
| `env` | `password_env` | supported, and flagged low-assurance in output (P2) |

```yaml
targets:
  - name: cdb-root-dev
    type: oracle
    dsn: "db-dev.example.com:1521/CDBDEV.pdb.example.com"
    admin: { username: C##SOPULI_SVC, auth: prompt }

  - name: cdb-root-qa
    type: oracle
    dsn: "db-test.example.com:1521/CDBQA.pdb.example.com"
    admin:
      username: C##SOPULI_SVC
      auth: { method: vault, secret: "ops/sopuli/qa/admin#password" }

  - name: cdb-root-prod
    type: oracle
    dsn: CDBPROD                                   # a TNS alias, see below
    admin: { auth: external }
```

`auth: prompt` as a bare value is sugar for `{ method: prompt }`, legal where the
method needs nothing else — which is why §2's and §4's examples read as they do.

**`method: vault` names a whole SecretRef** (§7), so it takes a `vault:` prefix
and the template tokens without a second addressing syntax to learn; with no
prefix it resolves in the target's own `vault:`. It is required — there is no
default admin path to fall back on, and a credential tool guessing at one is how a
run authenticates as something nobody chose.

**Which store serves it** is `bindings._vault_for`'s chain with one link removed. An admin credential belongs to a *target* rather than to an application,
so an `applications:` entry's `vault:` and an `overrides:` patch's have nothing
to say about it, and what is left is: the ref's own prefix, the target's
`vault:`, `defaults.vault`, then the run's own layers — `SOPULI_VAULT` and a
profile's `vault:`.

**The run's layers come last, and that is not a precedence violation.** It is
what `binding_stores.complete` already does, for the reason its module note
gives: those layers *fill holes and do not repoint arrows*. A target naming its
own store is a statement about that database, and an exported `SOPULI_VAULT` —
a property of whichever shell a run started in — must not silently redirect the
credential that reaches a production database to a different vault. P3's
ordering holds because the run layers are consulted only where the file said
nothing at all.

A target declaring `method: vault` with no store anywhere is refused when the
credential is read, naming every place one could be written. Not at load:
`SOPULI_VAULT` and a profile are properties of a run, so a file that is fine
under tomorrow's environment must not be rejected today — which is C15's
reasoning for bindings, applied unchanged.

**The store is opened only if this method is used, and once per run.** A run
authenticating from a wallet builds no store client, because the `vault` branch
is the only caller and the supplier is a function; an estate of thirty-four
targets sharing one vault authenticates once rather than thirty-four times,
which is also the difference between one entry in that vault's audit log and
thirty-four. **"Once per run" counts `doctor`'s `vaults` survey too.**
The survey opens every declared store and puts each client it opened into the
run's client map, the one every other reader takes its stores from, so an admin
credential in a surveyed store reuses that login. A store the survey could
not open is not cached: the admin credential tries it again and reports its own
failure on its own target.

A `{placeholder}` in that ref is rendered from a **target set's** dimensions, like
every other string a template writes. On an explicit target it is an error, because
nothing renders it: §7's tokens are expanded per account and target for an
application's ref, and an admin credential belongs to no account. Who — if anyone —
should expand `{env}` there is undecided, and refusing is the reversible half of
that: §10 already says an unresolved placeholder is an error rather than an empty
string.

**`method: env` names its own variable.** §6's single `SOPULI_DB_ADMIN_PASSWORD`
does not scale past one admin credential, so `password_env:` says which variable
holds this one; absent, it is that pair. Either way this source stays flagged
low-assurance wherever it is reported.

**`method: keyring` names its entry, and is not flagged** (#1417). `entry:` is
required, for `vault`'s reason: there is no default to fall back on. An
environment variable leaks to child processes, to `/proc/PID/environ`, to crash
dumps and to CI logs. A keyring entry is readable by the same user in an
unlocked session, the same exposure as a `0600` file, and a `file:` source is
not flagged either. Like `password_env:`, `entry:` takes a target set's
dimensions, so `entry: "cdb-{env}"` gives each generated target its own. On an
explicit target nothing renders a placeholder, so one left in `entry:` or
`password_env:` is refused when the file is loaded, as in `secret:`.

**A mutating command checks the `keyring` extra before it connects.** A
`method: keyring` target on an install without `sopuli-dba[keyring]` is
refused with the other plan-time refusals, exit 9, before any target is
changed. A locked keyring or a missing entry is found only when the entry is
read.

**And "flagged" means `SOPULI-W022`.** Every command that connects emits
one per target whose credential came from a low-assurance source; `doctor`
prints it as well, and the others leave it in `diagnostics[]`. P2 asks for the
flag *in output* and text is the default output, so something has to print it —
but the fact is a property of the file rather than of the run, identical every
time until somebody edits it, and a line under every rotation forever is one
nobody would still be reading. `doctor` is the verb that reports on the setup.
The message names the **variable** rather than the method, from
`Resolved.source`, because looking at where that variable is set is the whole of
what a reader does about it.

It is a flag and never a refusal: P2 supports this source, and bootstrapping an
estate that has no other way in is what it is for. What is owed is that the run
says so.

The flag follows `admin.LOW_ASSURANCE`, the set, rather than `method == "env"`.
A second low-assurance source joins the set and is flagged everywhere at once,
instead of sending somebody to find every reporting site again.

**`external` constrains the rest of the target**, and both halves are errors
rather than warnings:

- the `dsn` must be a **TNS alias** resolvable through `TNS_ADMIN`. External auth
  connects as `/@alias` and the wallet is keyed on that alias, so an EZConnect
  string has no entry to match — and the failure surfaces as an authentication
  error, which is the most misleading way for a config mistake to appear.
- a `username:` is **refused**, not ignored. The wallet supplies it. A file that
  appears to name the connecting account while the wallet names another is worth
  stopping for, not least because "who" is half of every audit record (P5).

Both are checked against the *expanded* estate, so an `overrides:` patch that
introduces the combination is caught too.

**Whether the wallet is actually there is a runtime question, not a load-time
one.** Both rules above are about the file and are errors; whether
`TNS_ADMIN` names a directory holding a readable `cwallet.sso` is about the
machine, changes between one host and the next, and is reported by `sopuli
doctor` in its `wallet` section rather than refused here. Loading a config on a
laptop for an estate that runs elsewhere is the common case, and a loader that
demanded a local wallet would break it.

#### What happens when one of these is resolved

Parsing says where the material lives; resolution reads it, and it happens **at
connect time rather than at load time** — `sopuli/admin.py`, beside
`sopuli/material.py` and for its reason: prompting and reading the environment
are I/O, and `04-testing.md` §4 keeps the config layer free of it as an
architecture requirement. The decisions below follow from it. Each is written
here because each is silent when it goes wrong.

**A target that names no source is refused, not guessed at.** `admin:` is
optional and so is `auth:` inside it, so a target can reach a connection having
named nothing. Picking up `SOPULI_DB_ADMIN_PASSWORD` because it happens to be
set is the tempting reading of §6 and it is a guess: §6 calls that pair *the
default for* `method: env`, which is a statement about a declared method and not
about an absent one. A credential tool that authenticates from whatever variable
it found lying in the environment, because the file said nothing, is doing the
thing P2's bootstrap section exists to prevent. The error names every method
and the variable, so the fix is the one line it quotes. Refusing is also the
reversible half: deciding later that a bare variable implies `method: env` only
widens what works.

**Whether there is a terminal is decided once, at the CLI boundary**, and the
prompter travels from there. `invocation.terminal_prompter()` builds a
`PasswordPrompt(ask=getpass.getpass)` when `sys.stdin` is a terminal and `None`
when it is not; `_pass_invocation` builds exactly one per run and hangs it on the
`Invocation`, and every command that connects passes it to `admin.resolve`.
**One per run is load-bearing rather than tidy** — the cache below is what makes
"one prompt covers every target that declares the same credential" true, and a
prompter built per target, or inside `resolve`, would ask once per target while
passing every other test in this section.

The boundary owns the decision because it is the only layer that knows the
process's own streams; `sopuli/admin.py` never names `getpass`, which would put
a terminal read one import away from the config layer. The question itself goes
through `output/tty.py`'s tolerant probe rather than `stdin.isatty()`,
because a detached stdin — a scheduler, a service manager — *raises* on being
asked, and that is precisely the run whose answer must be "nobody is watching".
On Windows the probe also requires a console, since `isatty()` is true there for
`NUL` — the stdin a scheduled task is most likely to have.
The question is never written to stdout: `getpass` puts it on the controlling
terminal, or on stderr, and stdout carries the run document (J1).

**`auth: prompt` with no terminal fails, and a verb that changes something
exits 8** — aborted, not config-invalid. The file is right, the invocation is
right, and the run stopped because it needed a human and there was not one;
sending a scheduler's owner to a config file with nothing wrong with it is the
worse message. The condition is answerable *before* anything is touched, which
is invariant 4's shape applied to a source rather than to a capability.
`safety.refuse_if_nobody_to_ask()` asks `needs_prompt()` over every target the
run may connect to, judged from the config before any vault document is read.
If any target would prompt, the whole run is refused, and the message names
every such target and its `admin.auth` key. A target where nothing is staged or
due is still counted: a run that needs a password on some days and not on
others is not one a scheduler can rely on, so it is refused every time and the
operator narrows it. A `--dry-run` is refused too when its preview connects. `creds apply
--dry-run` with no `--preflight` and no `--strategy` reads only the vault, so it
still prints its plan. The
verbs that call it are `creds apply`, `creds rotate`, `creds finish-rollover`,
`account suspend`, `account expire-password` and `account reset-password`.
`resolve()` refuses on the same condition at connect time, because the guard
nearest the pipe is the one that must not be missing.

**A verb that only reads reports the target and exits 1.** `doctor`,
`creds check`, `creds status` and `account list` treat a target they cannot
reach as one target's finding, so the refusal lands in that target's entry and
the survey goes on to the next. One target nobody can reach must not hide what
the others say. `creds generate` is not gated either: it reads the targets only
for their password limits, and a target it cannot read is a caveat, not an
error. Decision [#481](../decisions/log.md#481). A target that `doctor`
reached, or whose server refused the login, over its setup is the one
exception: `doctor` exits 9 for it (`03-json-output.md` §2, `targets`, and
[#1062](../decisions/log.md#1062)).

**A prompt never reads stdin**, which is how P5's *one stream, one reader*
survives contact with this method. `creds generate --from-stdin` (UC-1 §4) reads
the *account's* new password from the pipe, so a prompt falling back to stdin
would read that and send it to the database as the DBA's. Refusing when there is no terminal
makes the collision impossible rather than merely discouraged: a prompter exists
only when stdin is a terminal, and a terminal is not carrying a piped password,
so the two sources are mutually exclusive by construction and no ordering
between them ever has to be defined.

**One prompt covers every target that declares the same credential**, keyed on
*what the configuration declares* rather than on the username. The key is the
declaration site plus the **effective** username — the one `SOPULI_DB_ADMIN_USER`
may have overridden, not the one the file wrote:

- one `target_sets:` entry is one operator writing one credential down once, so
  its thirty-four generated targets are asked once. `username: sopuli_{tenant}`
  resolves differently per target and is therefore thirty-four credentials,
  asked separately — which is why the username is in the key at all;
- two explicit targets are two acts of writing it down and are asked twice even
  where the blocks are identical, because the file gives no reason to believe
  they are the same credential;
- the username **alone** is the unsafe key and is not used: two PDBs can hold
  same-named local accounts with different passwords, and a cache keyed on the
  name sends the first PDB's password to the second, where the ORA-01017 reads
  as a rotation problem;
- the DSN is deliberately *not* in the key. Targets generated from one entry
  point at different databases by design, so including it would defeat the cache
  entirely. Where those databases really do hold different passwords the run
  fails at the second one with an authentication error naming the target —
  diagnosable, and the file's own claim being wrong rather than a cache guessing.

Taking the username from the file alone gets two things wrong at once, which is
why *effective* is stated rather than implied. The operator would be **asked
about one account and connected as another**, since the variable outranks
`username:` — the two differ exactly when it is set, and the mismatch surfaces
as ORA-01017 long after the prompt. And the key would **separate targets the
variable has just made identical**: `sopuli_{tenant}` under
`SOPULI_DB_ADMIN_USER` is one account on thirty-four databases, asked about
thirty-four times. "What the configuration declares" means the value P3's layers
resolve to, not the lowest layer that had an opinion.

The prompt is also the one place a typed password becomes a `Secret`. The asker
the CLI supplies returns a `str`, because every terminal read does — `getpass`
included — and it is wrapped once, at that boundary, rather than by each
supplier. Invariant 2's argument applies to itself here: a supplier that forgot
would put a bare `str` where `repr` prints it in full.

**An empty answer is refused there, before anything is sent, and is not cached.**
Oracle has no empty password, so one can never authenticate. If it were sent, it
would come back as `DPY-4001` under `connectivity`, which points the reader at the
listener for what was one keystroke at their own terminal, and it costs a failed
login against a password-authenticated admin account's lockout counter. The
refusal is an `AdminCredentialError` — `config`, the class an empty `method: env`
variable and an empty vault path already raise, since all three mean *there was
nothing to send* — and it lands as a per-target finding, as the no-terminal
refusal does. It is refused rather than re-asked, because a refusal cannot loop;
not caching it means a later target sharing the credential asks again, which is
the re-ask within a run. **Only `""` is empty**: whitespace is an answer, because
Oracle can hold a quoted password of spaces.

**`SOPULI_DB_ADMIN_USER` outranks a target's `username:`** (P3: the environment
is layer 2, the target is layer 4) and is **ignored under `external`**. The
asymmetry with the refusal above is deliberate: a `username:` written beside a
wallet is somebody claiming something about *this* target and is worth stopping
for, while the variable is ambient and set once for a whole run — refusing a run
because one target of thirty-four uses a wallet would make the variable unusable
in a mixed estate.

### `run_as:` — the account `sql run` connects as

`sopuli sql run` (UC-3) never connects with `admin:`. It connects as the account
`run_as:` names, so that a statement runs with the privileges of a person or of
an application's owner and not with the tool's own. `run_as:` has the grammar of
`admin:`. It goes on a target, on a target set or in an `overrides:` entry, or
under `defaults:`. It does not go on a group, as `admin:` does not. A new optional
key is a minor bump of the schema (§9b): `run_as:` was added in config schema 5.4
(#1660).

| `method` | Its keys | |
|---|---|---|
| `external` | none | a wallet. No `username:`, as for `admin:`, and the `dsn` must be a TNS alias. Oracle only |
| `prompt` | none | interactive |
| `keyring` | `entry` | an entry under the service `sopuli` in the OS keyring |
| `env` | `password_env` | flagged low-assurance in output (P2) |

There is no `vault` method. The tool never logs in with a password that a store
holds for another purpose, and it does not manage this account.

`env` differs from `admin:` in one way: `password_env` is required. The default
variable, `SOPULI_DB_ADMIN_PASSWORD`, holds the admin's password, and a statement
would then run as one account with the password of another. For the same reason
`SOPULI_DB_ADMIN_USER` does not rename the `run_as:` user. `username:` is
required unless the method is `external`, and `auth:` is always required: a
block with no `auth:` would replace a complete `defaults.run_as` and name no
source, so it is refused when the file loads.

```yaml
defaults:
  run_as:
    username: dba_alpha
    auth: { method: keyring, entry: dba-alpha }

targets:
  - name: cdb-root-dev
    type: oracle
    dsn: db-dev.example.com:1521/CDBDEV.pdb.example.com

  # This target's own block wins over the default. The two are not merged key by key.
  - name: cdb-root-qa
    type: oracle
    dsn: db-qa.example.com:1521/CDBQA.pdb.example.com
    run_as:
      username: acme_owner
      auth: { method: keyring, entry: acme-owner-qa }
```

In a target set, `entry` and `password_env` take the placeholders of `for_each:`,
as `admin.auth` does. On an explicit target, and under `defaults:`, a
`{placeholder}` has nothing to substitute from and is refused.

**`--as USER` wins over both** and means `{ username: USER, auth: prompt }`. With
neither, the target is refused with exit 9. The message names the target and both
ways to fix it. There is no default account, and the tool never falls back to
`admin:`.

**The service account is refused.** A `run_as:` user, or an `--as` user, equal to
`admin.username` by `upper()` is refused at plan time with `SOPULI-20010`, and so
is a target whose `admin:` and `run_as:` are both `external`: a wallet holds one
credential for each alias. When `admin:` is `external` the config holds no name to
compare, and a `run_as:` that names a user is allowed
(`../use-cases/uc-03-run-statement.md` §2). On PostgreSQL the session is
refused too where the run-as role starts as the service role, or is a member
of it, directly or through other roles. A superuser is not counted as a member
([#1690](../decisions/log.md#1690)). On MySQL the session is refused where the
run-as account is granted the service account as a role, directly or through
other roles, active or not ([#1713](../decisions/log.md#1713)). On SQL Server
the session is refused where `ORIGINAL_LOGIN()` or `SUSER_SNAME()` is the
service login; one login is never granted to another
([#1728](../decisions/log.md#1728), Q4). There the run-as login also needs
`SHOWPLAN` in each database its statement names
(`02-mssql-privileges.md` §8).

### `oracle:` on a target — assertions, not settings

`scope` is one of the scopes P1 names, spelled the way the run document already
spells them:

| `scope` | |
|---|---|
| `non_cdb` | single-instance non-CDB (11.2, 12.1 non-CDB, 19c non-CDB) |
| `cdb_root` | the CDB root — common users, `CONTAINER=ALL` vs `CONTAINER=CURRENT` |
| `pdb` | a pluggable database, reached by its own service name |
| `app_root` | an application root — a distinct scope, not the same as the CDB root |
| `app_pdb` | an application PDB |

That is `scope.type` from the run schema (`docs/README.md` links the current
one), minus `unknown`, PostgreSQL's `cluster` and MySQL's `server`. The word a file *asserts* and
the word the tool *reports* are the same word, so a mismatch between them needs
no translation to explain. `unknown` is observation-only: something the driver
may find, never something a file can claim.

**Both keys are assertions.** The driver detects the real scope and container when
it connects (P1 `resolve_scope`), so what the file writes is a claim to be checked
rather than a setting to be applied — which is what UC-1's pre-flight already asks
for: *"the connection really is in the container the config claims"*
(`uc-01-app-credential-sync.md` §5). A declared value that disagrees with what the
driver finds is an **error naming both**. That is worth more than it sounds: it
catches a `dsn:` edit that silently repointed a target at a different container,
and a PDB whose role changed under an estate that still describes the old one —
neither of which any amount of load-time validation could see.

Being assertions, both are optional. A target that says nothing about its scope is
not incompletely configured; it just makes no claim, and the driver reports what it
found.

**A container is compared case-insensitively.** Oracle upper-cases an unquoted
identifier, so `container: freepdb1` in a file and `FREEPDB1` from `con_name` are
one container, and a check that said otherwise would fail on a correct estate
every time. A PDB created with a quoted lower-case name would defeat that; it is
exotic enough to be worth the trade in this direction, since the alternative
rejects the ordinary spelling on every run. The same rule already applies to
`C##` prefixes when the driver decides whether a name is a common user.

**An unresolved scope does not satisfy an assertion.** Where the driver reports
`unknown`, a declared scope is an error rather than a pass: a claim that could not
be checked is not a claim that held. Treating "we could not tell" as agreement
would let a broken capability probe look like a measurement.

**Open mode is checked separately, and only by the commands that write.** UC-1 §5
step 2 asks for read-write as part of pre-flight, but `check` reads and must keep
working against a physical standby — so refusing one belongs to the change
itself rather than to having connected. Every driver method that changes an
account refuses a target that is not open read-write, before it builds its
statement, and the pre-flight reports one as a finding. Implemented in
`sopuli/driver/oracle/capabilities.py` as `assert_scope` and
`require_read_write`, which are two calls for that reason.

**They do not constrain each other.** `scope: pdb` with no `container` is fine
unless something actually needs the value, and the thing that needs it is §7's
`{container}` token — where §4 rule 4 already makes an unresolved placeholder an
error, for a reason about the *template* rather than about the connection. So the
rule falls out of one that already exists rather than being a new one. `scope:
cdb_root` beside `container: CDB$ROOT` is redundant but not contradictory, so the
connect-time comparison decides it rather than the schema. `container_clause: ALL`
keeps its own guardrail (UC-1 §6.2) and belongs to an application, not here.

### `postgres:` on a target — how to connect to a cluster

A PostgreSQL target is the **cluster**, not one database in it. Every role
belongs to the whole cluster, so there is no scope to assert and no container.

```yaml
targets:
  - name: pg-prod
    type: postgresql
    dsn: pg-prod.example.com:5432
    environment: prod
    postgres:
      sslrootcert: /etc/sopuli/pg-prod-ca.pem
```

| Key | Default | Meaning |
|---|---|---|
| `database` | `postgres` | the database to connect through. It is only the way in |
| `sslmode` | `verify-full` | libpq's `sslmode`: `disable`, `allow`, `prefer`, `require`, `verify-ca` or `verify-full` |
| `sslrootcert` | none | the CA file that issued the server certificate. A Kubernetes operator usually issues it from a CA of its own. Only with `sslmode: verify-ca` or `verify-full`: libpq ignores the file below `require`, and under `require` it turns the mode into `verify-ca` without saying so |

These are settings, not assertions. The block is optional, and a target
without one connects with the defaults. `sslmode` accepts the weak values,
because `require_encryption` (§9) is the rule that refuses a password over an
unencrypted connection, for every product. A mode that does not verify the
server, `disable`, `allow`, `prefer` or `require`, warns with `SOPULI-W058`
on every run, once per target.

The target's `admin` is a role with `CREATEROLE` that is not a superuser.
[`02-postgres-privileges.md`](02-postgres-privileges.md) has its grants, and
§4 there says which roles not to declare: one whose password a Kubernetes
operator owns is one of them.

**Two targets that are one cluster are refused**, as a name declared twice is.
One set of roles would then be changed under two names. The tool knows a
cluster by its `system_identifier`, from `pg_control_system()`. A primary and
its standbys share it, which is right, because they share their roles too, so
declare one target for them. The check compares only the targets the run
connects to, and opens no connection to a target the selectors left out. The
second target to reach a cluster is refused with `SOPULI-20008`, a `config`
error naming both targets, and is that target's error in the run. `doctor`
reports it as the target's error and exits 9
([#1062](../decisions/log.md#1062)).

A cluster copied with `pg_basebackup`, or a standby promoted and split off,
keeps the identifier of the cluster it came from, and has its own roles from
then on. The tool cannot tell such a copy from a standby, so it refuses the
second of the two as well. To manage both, give each its own secret, with a
`secret_template` that contains `{target}` or a separate application entry for
each, and run one of them
per run with `--target`. The check compares only the targets one run connects
to. One secret shared by both would never be promoted, because the promotion
waits for every target the config declares for it (UC-1 §5). `doctor` over
both targets exits 9 for the same reason, so a gate that runs it runs it once
per target too. Reasons: [#1061](../decisions/log.md#1061). Any role
can read the identifier by default (`pg-system-identifier` in
[`../README.md`](../README.md) §*Verify before implementing*). Where a site
revoked it, the target is not checked: not knowing is not a finding. Every
command that connects says so in a warning, `SOPULI-W068`
([#1363](../decisions/log.md#1363)).

`report privileges` reads the schemas and objects of the one database a
target connects to (UC-5 §5). To report on every database of one cluster,
declare a target for each, at the same `dsn:` with its own
`postgres.database`, and run one per run with `--target`, as above. A run
that selects two of them refuses the second, unless the identifier could
not be read. Each target's report then
leaves out the databases the others connect to
([#1501](../decisions/log.md#1501)). Keep such targets in a file of their
own when other commands run over the file without `--target`, or declare
them with labels that a selector can leave out.

**The `dsn` is `host:port` and nothing else.** The host is a name, an IPv4
address, or an IPv6 address in brackets, such as `[2001:db8::10]:5432`. A
connection URI (`postgresql://…`) and a keyword string (`host=… port=…`) are
refused, because both can carry a password, the reason a vault address may not
hold one. The message does not repeat what was written.

**The `dsn` names the server, never a connection pooler such as PgBouncer**
(decided in [#1045](../decisions/log.md#1045)). The tool does not detect a
pooler before it connects, so a target that is one is not refused; it fails,
or worse, passes a check it should not. Measured behind PgBouncer 1.26.0 (`08_pgbouncer_probe.py`
in [`../measurements.md`](../measurements.md)):

- **`require_encryption` can pass when the password crosses in clear.** It
  reads the encryption of the session's hop into the server, which behind a
  pooler is PgBouncer's hop to the server, not the tool's hop to PgBouncer.
  `doctor`'s `ENCRYPTION` reads the same hop.
- PgBouncer refuses a wrong password with its own message and no SQLSTATE, so
  `creds check` reports a drifted role as `ERROR` (exit 1), not `DRIFT`
  (exit 3). `creds apply` and `creds rotate` log in with the new password
  before they change anything, so they stop there and change no database.
  `rotate` has already staged the new password in the vault's `pending`. The
  error is `08001`, and its hint says that the target is a pooler. PgBouncer
  sends the same message for a role with no password, and messages of its own
  for a role the server does not have and for a server it cannot log in to.
  Each of these is `08001` too. Its hint says that the target is a pooler,
  and what PgBouncer sends that message for.
- Where PgBouncer's `auth_file` holds another password than the server, it
  passes on the server's own refusal of the file's password. `creds check`
  reads that as the server's `28P01`, and reports `DRIFT` when the vault holds
  the file's password.
- A `db.query_timeout_s` makes PgBouncer refuse the whole connection, so every
  verb finds the target unreachable. Where PgBouncer ignores the `options`
  parameter, the budget is dropped without a message instead.

Connect to the server directly.

### `mysql:` on a target — how to connect to a server

A MySQL target is the **server**. Every account belongs to the whole server,
so there is no database to name and no container.

```yaml
targets:
  - name: mysql-prod
    type: mysql
    dsn: mysql-prod.example.com:3306
    environment: prod
    mysql:
      ssl_ca: /etc/sopuli/mysql-prod-ca.pem
```

| Key | Default | Meaning |
|---|---|---|
| `ssl_mode` | `VERIFY_IDENTITY` | MySQL's `--ssl-mode`, spelled as the mysql client spells it: `DISABLED`, `PREFERRED`, `REQUIRED`, `VERIFY_CA` or `VERIFY_IDENTITY` |
| `ssl_ca` | none | the CA file that issued the server certificate. Only with `ssl_mode: VERIFY_CA` or `VERIFY_IDENTITY`, the modes that check the server against it |

These are settings, as on a PostgreSQL target, and the block is optional. A
mode that does not verify the server, `DISABLED`, `PREFERRED` or `REQUIRED`,
warns with `SOPULI-W058` on every run, once per target. Under
`require_encryption`, `DISABLED` is refused before any connection.

The `dsn` is `host:port`, by the rule above for PostgreSQL: a connection URI
(`mysql://…`) and a keyword string are refused, because both can carry a
password.

**An account on a MySQL target names its host**, as `user@host`:
`acme_app@10.%`, or `acme_app@%` for the account any host reaches. MySQL keeps
one account per host, each with its own password, and which one a login reaches
depends on how the client connects, so a bare name would leave the others on
the old password ([#1202](../decisions/log.md#1202)). The name is split at the
last `@`, because a user name may contain `@` and a host may not, and both
parts must be non-empty. Neither part may start or end with a quote or a
space, as in `'acme_app'@'%'`: the file holds the names, not the SQL that
quotes them. A bare name is refused with exit 9, naming the
account, its application and the target. The same holds for a name a
`personal_accounts:` rule declares when its `targets:` reach a MySQL target.
`{user}` and `{host}` (§7) put the two parts into a secret ref.

```yaml
applications:
  - name: acme-mysql
    targets: [mysql-prod]
    accounts: [acme_app@10.%, acme_api@%]
    secret_template: "mysql/{host}#DB_CREDENTIALS/{user}"
```

The target's `admin` is an account with `CREATE USER` that cannot use
`SYSTEM_USER`. [`02-mysql-privileges.md`](02-mysql-privileges.md) has its
grants, and the tool refuses an account that can use `SYSTEM_USER`, with
`SOPULI-20007`.

`doctor` connects to the server and reports it. A mode that requires TLS,
`REQUIRED` or a verifying one, refuses a session that has none. Under
`DISABLED`, or `PREFERRED` against a server without TLS, a login the server
has not cached asks the server for its RSA public key and sends the password
encrypted with it. Nothing checks that key, so anything on the path can send
its own and read the password: the reason `SOPULI-W058` warns about these
modes ([#1407](../decisions/log.md#1407)).
`doctor --check-privileges` also reads the accounts the config declares on
the target, and names one that does not exist, one on another plugin, and a
declared user name that also exists at a host the config does not declare
([`02-mysql-privileges.md`](02-mysql-privileges.md) §4). UC-1's and UC-2's
commands run against a MySQL target ([#1223](../decisions/log.md#1223),
[#1225](../decisions/log.md#1225)). Two
targets that reach one server, known by its `server_uuid`, are refused with
`SOPULI-20008`, as two targets on one PostgreSQL cluster are. A replica has
its own `server_uuid`, and while it is read-only a write to it is refused.

### `mariadb:` on a target — how to connect to a server

A MariaDB target is the **server**, as a MySQL target is. Its block takes the
same two keys, with the same defaults and the same rules, because the tool
reaches both through PyMySQL:

```yaml
targets:
  - name: mariadb-prod
    type: mariadb
    dsn: mariadb-prod.example.com:3306
    environment: prod
    mariadb:
      ssl_ca: /etc/sopuli/mariadb-prod-ca.pem
```

**An account on a MariaDB target names its host** too, as `user@host`, split
and compared as on MySQL: MariaDB also keeps one account per host, with user
names compared exactly and hosts without case
([#1267](../decisions/log.md#1267)). `{user}` and `{host}` (§7) work the same
way.

`doctor` connects to the server and reports it, and `doctor
--check-privileges` audits the tool account and the declared accounts
([`02-mariadb-privileges.md`](02-mariadb-privileges.md), which has the tool
account's grants). UC-1's `creds generate`, `apply`, `check`, `rotate` and
`status` run against a MariaDB target ([#1270](../decisions/log.md#1270)), and
so do UC-2's commands (#1272) and `finish-rollover` (#1271). Two targets that
reach one server are refused with `SOPULI-20008`, as on MySQL. MariaDB has no
`server_uuid`, so the tool knows a server by its `@@server_uid`, which changes
at each restart and identifies a server only within one run
([#1286](../decisions/log.md#1286)). A replica has its own. A node of a
Galera cluster that is `Synced` is also known by its cluster, and two
targets on nodes of one cluster are refused as one
([`02-mariadb-privileges.md`](02-mariadb-privileges.md) §2.3). Declare one
target for the cluster.

### `mssql:` on a target — how to connect to an instance

A SQL Server target is the **instance**. A login belongs to the whole instance,
so there is no database to name. The client is pyodbc with Microsoft ODBC
Driver 18, which is a system package, as Oracle's Instant Client is
([#1538](../decisions/log.md#1538), decision 6). `doctor` connects to a SQL
Server target and reports it. UC-1's `creds generate`, `apply`, `rotate` and
`finish-rollover` change a password on one (#1551), `creds check` logs in
on one on a Linux host (#1552), `creds status` reads one (#1631), UC-5's
reports run there (#1555), and
UC-2's `account list`, `account suspend` and `account reset-password` run
there, with `account expire-password` refused by capability (#1554).

```yaml
targets:
  - name: mssql-prod
    type: mssql
    dsn: mssql-prod.example.com:1433
    environment: prod
```

| Key | Default | Meaning |
|---|---|---|
| `encrypt` | `mandatory` | how the connection is encrypted, as ODBC Driver 18's `Encrypt`: `optional` (`no`), `mandatory` (`yes`) or `strict` (TDS 8) |
| `trust_server_certificate` | `false` | `true` encrypts without checking the server's certificate. Only with `encrypt: mandatory` |
| `host_name_in_certificate` | none | the name the server's certificate holds, where the `dsn` names the server another way, such as by its address. Only with `encrypt: mandatory` |
| `server_certificate` | none | the server's own certificate, which the connection then accepts and no other. Only with `encrypt: strict` |

These are settings, and the block is optional. The `dsn` is `host:port`, by
the rule for PostgreSQL above.

**`mandatory` checks the server's certificate against the operating system's
trust store.** A connection is refused when the CA that issued the certificate
is not trusted, from Windows and from Linux (`sql/mssql/10_client_tls_probe.py`,
TL1). On Linux it connects once that CA is in the system store that OpenSSL
reads, and is refused when the certificate does not hold the name the `dsn`
uses (TL2, TL4). Put the CA in the operating system's store on the machine that
runs the tool. A CA in the Windows certificate store, and the name check on
Windows, are not measured: the probe does not change that store
(`mssql-client-tls`).

**There is no key for a CA file.** ODBC Driver 18's `ServerCertificate`, the
only file it takes, never connected when it named a CA, under any `Encrypt`
value or release (TL6). It does connect when it names the server's own
certificate, under `strict` only, so that is what `server_certificate` is.

**`strict` is not the default**, because SQL Server 2019 and 2022 reset every
strict connection in the measurements, and only 2025 accepted one (TL3,
`mssql-client-tls`). A server that does not accept `strict` resets the
connection, `10054`, during the TLS handshake, before the login. The tool
cannot read the server over a connection it resets, so a reset under
`strict` while connecting is the capability missing: the driver refuses the
target, exit 5, naming `strict_encryption` and the target, with the
driver's message and a hint to use `mandatory` (invariant 4). A network
fault that resets the connection reads the same, and the hint says so.
`doctor` reports the refusal for the target. A `report` command shows the
target as *not checked*, naming the capability, and exits 4 where nothing
else is wrong (UC-5 §3, #1555). `creds apply` and `creds rotate`
refuse it at plan time, before any password is drawn or any target is
changed, `--dry-run` included (#1551).

`optional`, and `trust_server_certificate: true`, warn with `SOPULI-W058` on
every run, once per target: anything on the network path can then present its
own certificate and read the password a run sets. `trust_server_certificate`
is kept, with the warning, for a server whose certificate cannot be checked
([#1549](../decisions/log.md#1549)). Under `require_encryption`,
`optional` is refused before any connection. A key under a mode where it does
nothing is refused, naming the target and the key: `trust_server_certificate`
under `strict`, where it changes nothing (TL7), or under `optional`;
`server_certificate` under anything but `strict`; and
`host_name_in_certificate` under anything but `mandatory`, the one mode whose
name check was measured, or beside `trust_server_certificate: true`, where no
name is checked. Where a target set's template writes the key and an override
changes `encrypt`, the refusal names the override's `encrypt` line, because an
override cannot remove a key its template writes.

**An account on a SQL Server target is a login name**, written as it is:
`acme_app`. It has no host part. The config compares two names by `upper()`,
as for every product, so it refuses `acme_app` and `ACME_APP` declared on one
target (invariant 5). That matches the server under its default collation,
which compares login names without case
([`02-mssql-privileges.md`](02-mssql-privileges.md) §4).

**Each product's keys stay on its own targets.** These are refused, each
naming the target and the key:

- a block of one product's keys on another product's target: `oracle:`,
  `postgres:`, `mysql:`, `mariadb:` or `mssql:` anywhere but on its own type;
- `admin.auth: external` on a PostgreSQL, MySQL, MariaDB or SQL Server target,
  because external authentication is an Oracle wallet;
- an application's `oracle: container_clause`, or an override's, where it
  binds to a PostgreSQL, MySQL, MariaDB or SQL Server target.

They are checked once the estate is expanded, since an `overrides:` patch can
change a generated target's `type` or add a block. A patch cannot remove a
block its template writes, so a target set whose template writes `oracle:` can
generate only Oracle targets. Put each product's targets in a target set of
its own.

### `groups:` — a mapping of name to selection

| Key | Meaning |
|---|---|
| `match` | **required** — the labels a target must carry. May not be empty: a group matching everything is `--all` with a name that hides what it does |
| `safety` | a `safety:` block, so a whole population can be marked `readonly` in one place. It applies to a run that reaches any target the group matches — nothing has to select *by* the group |

### `safety:`, wherever it appears

| Key | Meaning |
|---|---|
| `max_targets` | at least 1. Use `readonly: true` to block changes entirely — `max_targets: 0` is far more likely to be a slip that then blocks every run |
| `confirm_environments` | environments a mutation may not enter without an explicit yes |
| `readonly` | refuse every mutation |
| `delivery.allowed_methods` | the UC-2 delivery methods this layer permits. At least one — the list only ever narrows, so a layer permitting nothing could never be widened by a later one and is refused rather than stored |
| `require_encryption` | refuse to send a password over a connection that is not encrypted. Off by default. See below |

A block may be written under `defaults`, a profile, a target, a target set's
template or `overrides:` entry, or a group. §9 resolves the lot by taking the
safest of them.

```yaml
defaults:
  safety:
    delivery:
      allowed_methods: [vault_wrapped, one_time_link]
```

`delivery:` here is a **sub-block of `safety:`**, not the top-level `delivery:`
block of §1, and the two answer different questions: that one says which method
an estate uses and is overridden last-one-wins, this says which ones it *may*
use and can only be narrowed. Every entry is checked against the same set of six
method names, so an allow-list naming a method that does not exist is refused —
which under an intersection is the difference between a typo and an estate that
cannot deliver at all. There is no `forbidden_methods`, now or later.

Every field is optional, and an unset one stays unset rather than taking the
built-in default. §9 resolves safety by taking the *safest* of all layers rather
than the last one, and "safest of all layers" needs to know which layers said
nothing.

#### Where a block may be written, and when each one is merged

`defaults` and a profile are properties of the **run**, so they are resolved at
the boundary before a verb starts. A target's and a group's are not: which of
them applies depends on which targets the run is about to reach, and at the
boundary no selector has been applied yet. So they are merged a second time, once
a verb has narrowed its estate and before it builds its plan —
`sopuli/safety.py`'s `for_estate`, through the same resolver and on the same
contributions, so the ratchet stays one mechanism rather than two that have to
agree.

**A target speaks when the plan names it**, which is the set
`plan.blast_radius` counts. A declared target this run touches nothing on is not
reached, and a block on it says nothing about this run. A group speaks when it
matches a target that is in the plan.

#### What `readonly` does when it fires

**It refuses the whole run, at plan time.** A run that reaches one readonly
target does not apply to the others and report the first as skipped. The other
readings were rejected:

- **Skipping the marked targets** would make `readonly` mean two different things
  depending on where it was written — a refusal under `defaults`, a filter on a
  target — and it does not generalise to the rest of the block: there is no
  per-target reading of `max_targets` that skips its way under a ceiling, and a
  `safety:` block is resolved as a unit. It also turns an incomplete rotation
  into an exit code somebody has to notice.
- **Refusing without saying what to do** is the same refusal with less in it. The
  cost of refusing is real — one readonly PDB in a selection of two hundred stops
  the other hundred and ninety-nine — so the message names the marked targets,
  the key that marked each one, and the selectors that would leave them out.
  Narrowing is the mechanism the tool already has for "operate on less than
  this", and handing it back is what makes the operator's call theirs rather than
  the tool's.

At **plan time** rather than on the way past, which is invariant 4: a readonly
target discovered while the estate is being walked is exactly the generic
mid-execution failure that invariant forbids. Exit 8, `category: policy`, like
every other refusal in the block.

The message names a target and the key, and the key is where it was *written* —
a generated target's block lives in its set's template, or in the `overrides:`
entry that patched it, and pointing at the template when an override is the
reason would send the reader to the one place the value is spelled the way they
expected. A group has no key of its own to point a target at, so the refusal
pairs the two: which database is protected, and which line protects it.

```
$ sopuli creds apply --application acme --dry-run
sopuli: applying a password is a mutation, and `safety.readonly` is set on 1 of the 2 targets it reaches
  hint: readonly: free-pdb (targets[0].safety.readonly); no layer can relax it (invariant 10) -- narrow the run with --target, --group or --select so it does not reach it, or read instead with `sopuli creds check` or `sopuli creds status`
```

Where every target in the plan is marked there is no narrowing to offer, and
saying "narrow the run" would be advice that cannot work, so the message says so
instead:

```
$ sopuli creds apply --application acme --dry-run
sopuli: applying a password is a mutation, and `safety.readonly` is set on the target it reaches
  hint: readonly: free-pdb (groups.sandbox-pdbs.safety.readonly); no layer can relax it (invariant 10) -- no narrowing of this run can avoid it, so read instead with `sopuli creds check` or `sopuli creds status`
```

`--dry-run` is refused with the rest, for the reason `defaults` already refuses
it: under `readonly` the mutating verbs are unavailable, and the read-only verb
is how you ask.

**`lock break` is the one mutating verb a target's or a group's block does not
reach**, and that is a decision, not a verb that was missed. The last of these
reasons settles it:

- It addresses a **vault document by path** and takes no selector, so there is no
  estate for layer 4 to arrive from. It acts on the lock named whether or not the
  configuration declares a binding for it. That is why the verb can clear a
  leftover at a path the file no longer names.
- `readonly` on a *target* is a statement about that database. The lock is not
  the database, and breaking it changes no credential — it takes an advisory lock
  and fences its holder.
- **It protects nothing that is not already protected.** Every verb that would
  use the lock to change that target — `rotate`, `apply`, `generate`,
  `finish-rollover` — is refused by the same block. So gating `lock break` here
  would block a harmless cleanup and guard nothing, and the operator left holding
  a stuck lock on a readonly population would have to edit their config to clear
  a record that could not have been used against them.

`defaults` and a profile still refuse it, and there the statement is a different
one and coherent: *this file may not write anything*, lock store included.

#### Seeing what a file guards

A block's effect is enforced; **where it is written** is a separate question.
`config show --explain` reports the *run's* settings. `config show` builds no
plan, and it does not merge the selected targets' `safety:` blocks into the run's
settings, even when `--resolved` narrows it by a selector. So
`safety.readonly = false [built-in default]` is the correct answer there for a
file whose target sets it — §9 defines that phrase as *nothing else spoke*, and
about the run, nothing did. So `config show` also has a **`safety` section**: one row per key, by the key that
writes it, over every place a block may appear.

```
safety
KEY                                                         VALUE      NOTE
defaults.safety.confirm_environments                        prod
groups.legacy.safety.confirm_environments                   prod, uat
profiles.audit.safety.readonly                              true
target_sets.appdb.overrides.appdb-dev-beta.safety.readonly  true
target_sets.appdb.safety.max_targets                        4
targets[0].safety.max_targets                               1
targets[0].safety.readonly                                  true
```

These are decisions:

- **Every block, not only the object layer.** `defaults` and a profile are already
  visible in `--explain`'s table, and omitting them here would make this section
  its own half-truth — a map of a file's guards with some kinds of place
  missing. The two views answer different questions and both are worth having.
- **One row per key, not per block**, because a key path is what gets edited and a
  block writes several of them. Deduplicated by that path, which collapses a
  target set's template to one row however many targets it generates — the
  template is one line in the file.
- **An `overrides:` entry is its own line.** Reporting a patched key against the
  template would point at the place the value is spelled the way the reader
  expected. Keys the override did **not** write stay on the template's line, which
  is the same rule the enforcement uses (`sopuli/settings/sources.py`).
- **A defeated relaxation is marked, not hidden.** An override asking for less than
  its template loses the ratchet, and its row says `defeated by the ratchet`.
  Dropping it would leave somebody who wrote `readonly: false` with no sign of it
  anywhere — this section's own failure in miniature — and showing it unmarked
  beside rows that are in force would read as an effective value. A row is marked
  only where nothing it applies to ever reads it, so a template lowered by one
  generated target's override is not called defeated while it governs the rest.

The section is absent from a file that writes no block.

**`--resolved` answers it per target instead**, and the JSON contract with it:
`config.targets[].safety` is the block in force for that target after the template
and any `overrides:` entry have been ratcheted together, or `null`. `defaults`, a
profile and a group are not folded in — none is a property of a target, and
folding them would make one object's answer depend on four while hiding which.
`03-json-output.md` has the field.

#### What `confirm_environments` does when it fires

Every mutating verb consults it except `creds rotate` and `lock break`. `creds
rotate` does not, and that is not an omission: UC-1 §8 step 1 makes its
confirmation unconditional, so the setting could only ever make that gate weaker.
`lock break` does not either, for the same reason one step further along — it
always confirms and takes `--force` on top.

These are decisions:

- **It matches the environments the *run* reaches**, not the ones the file
  declares. `plan.blast_radius.environments` is the list. A run narrowed to dev by a selector is not asked about
  prod merely because prod exists elsewhere in the estate — a gate that asked
  every time is one that gets switched off within a week.
- **`--confirm` satisfies it.** P5 says every mutating command supports
  `--confirm`, and this setting says these environments are not entered without
  an explicit yes; the flag is that yes, given in advance. So the setting
  configures *where a yes is required*, not a second gate that a yes cannot
  answer. A scheduler adds one flag rather than keeping an environment list in
  step with its config.
- **Unattended is a refusal, not a prompt.** With no terminal there is nobody to
  ask, and click's EOF abort would tell an operator that the run stopped without
  telling them what to type. Exit 8, `category: policy`, naming the setting, where
  it was written, and both `--confirm` and `--dry-run`.
- **Every verb asks after its plan-time checks** (#1214, #1257, #1261). A yes
  followed by a refusal means nothing. The unattended refusal still comes
  before any login, and where the run will ask, the plan is printed before the
  first login that can ask for a password. A run with nothing to do neither
  asks nor refuses. What comes before the question differs by verb:
  - `account reset-password` and `account expire-password`: the checks' logins
    to each target. A reset opens its delivery store only after the answer.
  - `creds apply`: opening the stores, reading the documents, and the
    `require_encryption` and attribute checks. The run reads the documents
    again under the lock and acts on that read. The `--preflight` survey runs
    under the lock, so it comes after the answer: a person reading the plan
    holds no lock.
  - `creds finish-rollover`: opening the stores and reading the documents. It
    reads them again after the answer, as `creds generate` does, so a
    `pending` staged while the question waited keeps the window open.
  - `creds generate`: opening the stores and reading the documents, the
    constraint reading's logins to each target, and the refusals the read
    decides: a staged `pending` without `--overwrite-pending`, and under
    `--promote` a `current` without `--overwrite-current`. The plan is printed
    after the read, which fills in its stages, and before the constraint
    reading. After the answer the run reads the documents again, and checks
    both refusals and the stores' version limits again.
  - `creds rotate`: opening the stores, reading the documents, and the
    `require_encryption` and attribute checks. Its question is its own, asked
    of every run (UC-1 §8), not this setting's; its unattended refusal comes
    before any login too.
  - `account suspend`: nothing. It makes no login before the question, and
    every check after it reports on its own row rather than refusing the run.
- **`--dry-run` is never gated**, which is the opposite of `readonly` and right
  for the opposite reason. `readonly` decides whether a verb is available at all;
  this decides assent, and a preview is how somebody works out what they are
  assenting to. Prompting before printing the plan would ask for a yes to the
  question the operator ran the command to see.

`--force` does not satisfy it and is not consulted: P3 puts `--force` on
the *account* guardrails of `02-oracle-privileges.md` §4 and never on a safety
setting. It is not a setting, has no layer to arrive on, and so has nothing to
relax (invariant 10).

**There is no built-in list, and that matters.** Requiring confirmation by
default for a target marked `environment: prod` would be a built-in
`confirm_environments: [prod]`. §9 forbids that: a built-in in a union ratchet is
a floor that no layer could ever remove. §9's own worked example of the trap is
`confirm`.

C17 decided this. If §9 gave way here, it would gain an unremovable floor and
lose the property that makes the precedence table readable. A default that some
estates would want is the smaller loss, and any estate can write it in one line. So confirmation is **opt-in**, `environment: prod` is a label like any
other, and a site that wants the prompt lists `prod` — which is the thing the
estate was always going to have to do for `staging` or `uat` anyway.

The consequence is worth stating plainly rather than leaving to be inferred: an
estate that marks a target `environment: prod` and writes no
`confirm_environments` is **not prompted**, and that is specified behaviour and
not an unimplemented trigger.

#### What `require_encryption` does when it fires

`ALTER USER ... IDENTIFIED BY` carries the new password, and over an
unencrypted connection it crosses the network in clear. Without the setting, the
run says so with `SOPULI-W031` or `SOPULI-W032` and goes on (#697). With it,
`creds apply`, `creds rotate` and `account reset-password` refuse a target whose
connection is not encrypted, at plan time: exit 5, before any password is drawn
or any database is changed (invariant 4). `--dry-run` is refused the same way. A
connection whose encryption could not be read counts as not encrypted. `creds
check` is not affected, although its logins authenticate with the vault's
password over the same connection: Oracle's logon protocol is a challenge and
response, and the password itself never crosses the network. Only the statement
that sets a password carries it in its text.

**Per target, unlike `readonly`.** The setting decides whether one connection
may carry a password, so a group that requires it for `prod` does not require it
of a `dev` target in the same run. `defaults` and a profile speak for every
target; a target's, a target set's or a group's block speaks for that target.

The run reads the connection again just before each statement that sends a
password. A target the plan-time read could not reach is refused there, on its
row, so a refusal at plan time is not the only check.

**A PostgreSQL target under `sslmode: disable` is refused without a
connection** (#1058). That mode never encrypts, so the config already says what
a connection would. The hint names the key that required encryption and the
`sslmode` line. `allow` and `prefer` may still negotiate TLS, so the connection
decides for them, as for every other mode. The setting does not ask for a
verified server: `require` passes it, and warns with `SOPULI-W058`. A MySQL
target under `ssl_mode: DISABLED` is refused the same way (#1221), and
`PREFERRED` is left to the connection. So is a SQL Server target under
`encrypt: optional` (#1549).

Here `encrypted.yaml` sets `defaults.safety.require_encryption: true`, and the
target's connection has no NNE:

```
$ sopuli --config sopuli.yaml --config encrypted.yaml creds apply --dry-run
Plan: 2 accounts x 1 target = 2 applys   [dev]

ACCOUNT          TARGET    INTENT                               SECRET
acme_app_user    free-pdb  verify, password_set, vault_promote  vault-dev:acme/dev/acme
acme_batch_user  free-pdb  verify, password_set, vault_promote  vault-dev:acme/dev/acme

shared secrets (1 document):
SECRET                   TARGETS   ACCOUNTS
vault-dev:acme/dev/acme  free-pdb  acme_app_user, acme_batch_user
sopuli: target "free-pdb" does not support encrypted_connection
  hint: `defaults.safety.require_encryption` requires it, and this connection's encryption is none: require NNE or TLS on the server (SQLNET.ENCRYPTION_SERVER = REQUIRED in its sqlnet.ora, or a TCPS listener endpoint)
```

The setting is the tool's guard for a site that cannot set
`SQLNET.ENCRYPTION_SERVER = REQUIRED` on every target. The server setting is
the fix, because it covers every client. Reasons:
[#857](../decisions/log.md#857).

---

## 4. Target templating (`target_sets`)

Listing 35 PDBs by hand is not viable, and the list changes when a tenant is
added. A target set generates targets from a name template, a DSN template, and
one or more dimensions.

### Rules

1. `for_each` has exactly **one outer dimension** — its key names the dimension
   (`env` above), and its values are maps of variables.
2. Inside an outer value, **at most one** variable whose value is a list becomes
   the **inner dimension**, expanded per outer value. That is what allows a
   different tenant list per environment. A value may have none, in which case it
   generates a single target.
3. Every combination produces one target. `name` must render uniquely; a
   collision is a validation error.
4. Every `{placeholder}` in `name`, `dsn` and other string fields is substituted
   from the dimension values and variables in scope. An unresolved placeholder is
   an error, never an empty string.
5. `overrides` patch generated targets **by rendered name**, after generation.
   Any key may be patched except `name` itself — the rendered name is the key the
   patch is found by.
6. Nesting stops at two levels. If you need three, write a second target set —
   this is deliberate, because a general templating language in a credential tool
   is a debugging liability. Concretely, all three of these are errors rather
   than something quietly flattened: a second list variable in one value, a
   variable whose value is a mapping, and a list of lists.
7. Where a value has an inner dimension, it must be the **same variable in every
   value** of the outer one. Dimension values become labels, so a set where `dev`
   expands over `tenant` and `qa` over `shard` is two populations that no single
   `--select` can address, written as though it were one estate. The remedy is
   rule 6's: write a second target set.

Variables are substituted as written, so `port: 1521` and `port: "1521"` render
identically. Two things to know: a boolean is refused rather than stringified
(`pdb_suffix: true` would render as `True`), and an unquoted value with a leading
zero is a YAML 1.1 octal — `port: 0640` is the number 416. Quote anything whose
digits matter.

### What substitution is, exactly

Implemented in `sopuli/config/expansion.py`, and deliberately not a template
language (C7): `{name}` is looked up in one flat scope and that is all there is.

| | |
|---|---|
| **In scope** | the outer dimension (`{env}`), the scalar variables of the value being rendered, and the inner dimension's current value (`{tenant}`) |
| **Substituted in** | every string the template writes — `name`, `dsn`, `environment`, `vault`, `admin.username`, `admin.auth.secret`, `admin.auth.password_env`, `admin.auth.entry`, `oracle.container`, `postgres.database`, `postgres.sslrootcert`, `mysql.ssl_ca`, `mariadb.ssl_ca`, `mssql.host_name_in_certificate`, `mssql.server_certificate`, `labels` keys and values, `safety.confirm_environments`. A field left unrendered would reach a connection string, or a vault, with its braces intact |
| **Not substituted in** | `type`, `oracle.scope`, `postgres.sslmode`, `mysql.ssl_mode`, `mariadb.ssl_mode`, `mssql.encrypt`, `mssql.trust_server_certificate`, `safety.max_targets`, `safety.readonly`, `safety.require_encryption`, `safety.delivery.allowed_methods`, `admin.auth.method`. They are closed sets, numbers or booleans, so a placeholder there is already refused when the set is read |
| **No escaping** | there is no way to write a literal brace. An unbalanced or empty one (`{`, `{}`) is an error, not a literal |
| **Shadowing** | a variable may not share the name of the dimension it sits under — `for_each: { env: { dev: { env: production } } }` gives `{env}` two meanings, and either choice silently decides a rendered secret path |

An `overrides:` patch is rendered in the same scope as the target it patches, so
a placeholder is resolved there too rather than reaching a DSN intact. A patch
merges rather than replaces: `oracle: { container: X }` keeps the `scope:` the
template set, `labels:` keeps the dimension labels `--select` found the target
by, and a key the patch does not mention keeps its generated value. The one
exception is `admin.auth`, which is replaced as a whole: its keys belong to its
`method:`, so merging `{ method: prompt }` over `{ method: vault, secret: … }`
would leave a prompt carrying a ref that means nothing. Patching
`admin: { username: … }` alone still keeps the `auth:` the template chose. A `safety:`
block written in a patch is not a way to relax one — §9 resolves the effective
setting by taking the safest of all layers.

### Labels

Each generated target carries its dimension values as **labels**
(`target_set: appdb`, `env: qa`, `tenant: delta`). Labels are what make
selection ergonomic:

```bash
sopuli creds check --select env=dev
sopuli creds check --select env=prod,tenant=beta
sopuli target list --select env=qa
```

```yaml
groups:
  dev-pdbs: { match: { target_set: appdb, env: dev } }
```

A `--select` is every pair at once, the same conjunction a group's `match:`
means — one selector language whether it was written in the file or typed. It
may be repeated (`--select env=qa --select tenant=beta`), which accumulates.
Two values for one key is refused rather than read as "or": a conjunction can
only answer that with an empty estate, and set membership is exactly what C2
leaves open. An implemented command shows what it filtered by, so output that
covers part of an estate cannot be mistaken for the whole of a small one.

Explicit `targets:` entries may carry `labels: {}` of their own, so the two kinds
mix in one selection. `environment:` remains a first-class field rather than a
label, because safety rules key on it.

Only the dimensions become labels, not every variable: `host` and `db_domain`
say how to connect, and offering them to `--select` would offer choices that
select nothing meaningful. A template may add labels of its own, and one that
contradicts a dimension — `labels: { env: production }` under `for_each: { env:
… }` — is an error rather than a silent winner either way. Writing the same
value twice (`labels: { env: "{env}" }`) is redundant and allowed.

### Seeing what it produced

Generation is invisible until it goes wrong, so `target list` is a first-class
command:

```
$ sopuli target list --select env=qa --output text
config: /etc/sopuli/config.yaml
select: env=qa

NAME                DSN                                              ENV  SCOPE  SOURCE
appdb-qa-alpha      db-test.example.com:1521/alphaqa.pdb.example.com  qa   pdb    target_set appdb
appdb-qa-beta       db-test.example.com:1521/betaqa.pdb.example.com   qa   pdb    target_set appdb
appdb-qa-delta      192.0.2.75:1521/deltaqa.legacy.example.com        qa   pdb    override
appdb-qa-epsilon    db-test.example.com:1521/epsilonqa2.pdb.example…  qa   pdb    override
…
8 targets (8 generated, 2 overridden)
```

An overridden target is still a generated one, so `overridden` counts some of
the `generated` targets again.

No VAULT column, unlike the estate table in `config show --resolved`: which
store masters a target is a fact about the binding, and this view is about the
target. Both are offline, and both count the estate with the same code, because
two commands disagreeing about how many databases are in scope is worse than
either being wrong alone.

`sopuli config show --resolved` expands target sets fully, so what the tool will
act on is always inspectable without connecting to anything.

---

## 5. Profiles — how a run is invoked

### The distinction that makes them coherent

**`environment` and labels describe what you are pointing at. A profile describes
where you are running from.**

`--profile scheduled` never changes which targets or accounts are in scope. It
changes how the tool behaves while it works on them: whether it may prompt, how
long it waits for a database, what it prints.

This is the one thing to get right, because a selector-shaped option that is not
a selector is a bad footgun in a tool that rotates credentials. Hence the naming
rule below.

### Why the concept exists at all

The same config is used from a laptop, from a CI job, and from a scheduler, and
those three want genuinely different behaviour:

| | interactive | ci | scheduled |
|---|---|---|---|
| may prompt for confirmation | yes | no | no |
| output | text | json | jsonl |
| blast-radius guard | tight, a human is watching | wide, the plan is reviewed in the PR | wide |

Without profiles this lives in environment variables scattered across a workflow
file — unversioned, unreviewed, and invisible when someone asks why the nightly
run behaved differently from the one they just did by hand.

### What a profile may contain

A closed list. Anything else is a validation error.

| Key | Effect |
|---|---|
| `vault` | which named store to use, by name |
| `vaults.<name>.*` | how to *reach* a named store — everything except the keys below. This is what lets a profile say "token from a laptop, AppRole from CI" without re-declaring the store. Not `type`, `non_production` or `locking`, not an OCI store's `vault_id`, `compartment_id`, `key_id` or `region`, and not a `file` store's `identity`, `recipients` or `max_versions` — see below (C13) |
| `safety.*` | any key of a `safety:` block (§3a): `max_targets`, `confirm_environments`, `readonly`, `delivery.allowed_methods`, `require_encryption` |
| `locking.break_expired` | may an unattended run take over an expired lock? The profile is where this belongs: it is a property of running without anybody watching |
| `confirm` | whether interactive confirmation is possible at all. `false` makes every gate that would prompt refuse with exit 8 instead, even at a terminal; `--confirm` still answers in advance, except for the seen reset, which then cannot run. Unset means "ask if stdin is a terminal" |
| `output` | `text` \| `json` \| `jsonl` |
| `db.connect_timeout_s`, `db.query_timeout_s` | slower budgets for unattended runs. `connect_timeout_s` defaults to 30 s — a connection that times out has applied nothing. `query_timeout_s` defaults to **no bound**, deliberately: a call timeout cancels the round trip without undoing what the server did with it, and `ALTER USER` is not transactional, so an imposed default turns a slow success into a run that cannot say whether the password changed. Invariant 7 has no answer for that state; an operator may still set one. **Both are consulted**: `_timeouts()` in `sopuli/cli.py` resolves the pair and passes it to every driver the tool builds, so a profile narrowing either changes what the connection does. `tests/settings/test_settings_are_wired.py` checks that each has a reader |

### Reaching a store differently, without redeclaring it

A profile's `vaults:` entries are **partial** — they patch a store declared in
the top-level `vaults:`, key by key, and naming a store that does not exist there
is an error rather than a new declaration. The case this exists for:

```yaml
vaults:
  vault-prod:
    type: hashicorp
    addr: https://vault.example.com
    mount: secret
    auth: { method: token }          # a laptop, with ~/.vault-token

profiles:
  ci:
    vault: vault-prod
    vaults:
      vault-prod:
        auth:                        # the same store, a different way in
          method: approle
          role_id:   { env: SOPULI_VAULT_ROLE_ID }
          secret_id: { env: SOPULI_VAULT_SECRET_ID }
```

`type` is not patchable: a store that is HashiCorp from a laptop and OCI from CI
is two stores, and pretending otherwise would put a `vaults:` name in the audit
trail that means different things depending on how the run was started.
`non_production` and `locking` are not patchable either, and for the sharper
reason — both are guardrails. `non_production` is what §10 checks a `prod` target
against, and `locking: advisory-only` is the operator conceding a store cannot
hold P5's lock. A profile that could set either would be a way to relax a safety
setting from the invocation context, which invariant 10 forbids outright.

An OCI store's `vault_id`, `compartment_id`, `key_id` and `region` are not
patchable, because each names which OCI vault the store is, as `type` names
its backend. A different value is a second store: declare it under `vaults:`.
A `file` store's `identity`, `recipients` and `max_versions` are not patchable,
because they say how the store's file is encrypted and kept, so they are
written once, on the store's entry. An identity that differs by machine can be
`identity: {env: NAME}`.

**Everything else is patchable.** Stating the rule as the complement means a key
added to a vault entry becomes patchable unless somebody writes down why it is
not — which fails loudly for whoever adds the next guardrail and quietly for
nobody.

`sopuli/config/vault_layers.py` applies it in the same single pass that merges
layers 4 and 5. Resolving those two first and folding the
profile in afterwards would give the right *value* for an overridden key and the
wrong *provenance* — and for `tls.verify`, the one vault key under the ratchet,
it would report the winner of the first pass rather than the layer somebody has
to go and edit. So the active profile has to be chosen before the file's stores
are merged, which is why `build_config` takes the profile name.

A profile that is declared and not active patches nothing: rule 1 below is that
exactly one profile is active, so the rest are inert text in the file.

### What a profile may not contain

Rejected at validation, with a message naming the key:

- `accounts`, `applications`, `secret`, `secret_template` — the account→secret
  binding is the safety-critical part and must not vary by how you invoked the
  tool. This is the same rule as §6's "not overridable" list, for the same reason.
- `targets`, `target_sets`, `groups`, or anything that selects — a profile is not
  a selector.
- `environment` on any target — you cannot relabel prod as dev by choosing a
  profile.
- `policies.*.password.*` — a weaker password policy is a reviewed config change,
  never a side effect of running from CI.
- `vaults.<name>.type`, `.non_production`, `.locking`, and any `vaults:` name not
  declared at the top level — see above.

### Resolution rules

1. **Exactly one profile is active.** Selected by `--profile NAME`, else
   `SOPULI_PROFILE`, else `defaults.profile`, else none. Multiple profiles do not
   compose; if you want a variant, write it out. The chain is the ordinary one —
   `--profile` and `SOPULI_PROFILE` are layers 1 and 2 of the `profile` setting,
   and `defaults.profile` is layer 5 — so it is resolved by the same resolver as
   everything else, and `config show --explain` attributes the *choice* as well
   as what it supplied.
2. **No inheritance.** Profiles are flat and independent. A three-line duplicate
   is cheaper to read than an inheritance graph in a credential tool.
3. **Keys sit directly in the profile**, mirroring the shape they have under
   `defaults`.
4. **Precedence layer 3**, between environment variables and per-object settings
   — see §9. A CLI flag or a `SOPULI_*` variable still wins over the profile.
5. **The safety ratchet still applies.** A profile may make `safety` stricter but
   never looser than any other layer. `profiles.ci.safety.max_targets: 200` only
   takes effect if no other layer sets something lower; `readonly: true` anywhere
   cannot be undone by a profile.
6. **Selecting an undefined profile is an error**, not a silent fallback to
   defaults. A typo in `--profile` must not quietly give you interactive
   behaviour in a scheduler. Exit 9, like every other name in the file that names
   nothing, and the message lists the profiles that are declared. A name written
   in `defaults.profile` is reported against that key; one typed on the command
   line has no line to point at, so it is reported against the file.

**Every key a profile may write is read.** Through the resolver, layer 3
supplies `output`, `confirm`, `safety.*`, `locking.break_expired`,
`db.connect_timeout_s` and `db.query_timeout_s`. Two keys are read outside it. A
profile's `vaults.<name>.*` is merged into the store's declaration while the
file is built (`sopuli/config/vault_layers.py`). Its `vault` is the store a
binding or an admin credential falls back to when nothing more specific names
one (§3a). A key joins the profile with its consumer, which is the
rule `sopuli/settings/registry.py` states. A profile's `verify:` and
`rotation:` keys are refused by name, because no verb would read them (§10).

### Naming

Name profiles after **invocation context**: `interactive`, `ci`, `scheduled`,
`maintenance`. Never after an environment.

Validation **warns** when a profile name matches any target's `environment`
value, because `--profile prod` reads like a target selector and is not one. It
is a warning rather than an error only because a site may have a legitimate
reason; the warning text says what the flag actually does.

### Reporting

The active profile appears in `config show --explain` and in the JSON output's
`invocation.profile`, and every setting it supplied is attributed to it:

```
output             = json    [profiles.scheduled.output]
profile            = scheduled  [cli --profile (verb)]
safety.max_targets = 1       [defaults.safety.max_targets]
                     profiles.scheduled.safety.max_targets asked for 200; …
```

That last line is the case worth being able to see. The source is the key path
rather than the layer word plus the profile name — the same choice `defaults.*`
rows make: the question the view answers is *what do I edit*, and a
key path answers it while `[profile scheduled]` sends somebody looking.

`invocation.profile` is reported whether or not the profile changed anything,
unlike `options`: *which* profile a scheduled run was invoked under is the first
question when two runs over one config behaved differently, and answering it only
when a key happened to differ would be answering a different one. It is omitted
when no profile is active.

---

## 6. Environment variables

Naming: `SOPULI_` + upper-snake path, `__` for nesting into a named object.

| Variable | Overrides |
|---|---|
| `SOPULI_CONFIG` | config file path |
| `SOPULI_PROFILE` | active profile (§5) — the usual way a CI job or scheduler selects one |
| `SOPULI_VAULT` | default vault name — layer 2 of the same setting `defaults.vault` writes |
| `SOPULI_VAULT_ADDR` | address of the **default** store: whichever one `SOPULI_VAULT` or `defaults.vault` names. Refused when neither does — see *Which store is "the active" one* below. `--vault-addr` is the same setting one layer up |
| `SOPULI_VAULT_TOKEN` | token for the active vault. Outranked by `--vault-token-file` and by a store's own `token:` (§3a); there is deliberately no flag carrying a token value, so this is the answer where writing one to disk is awkward |
| `SOPULI_VAULT__VAULT_DEV__ADDR` | address of a *specific* named vault. Another key under `SOPULI_VAULT__` is refused, and the message names the keys that can be addressed this way |
| `SOPULI_DB_ADMIN_USER` / `SOPULI_DB_ADMIN_PASSWORD` | admin credentials (password is low-assurance, flagged in output). The password pair is the default for `admin.auth: { method: env }`; a target may name its own variable with `password_env:` (§3a) |
| `SOPULI_ORACLE_CLIENT_LIB_DIR` | Oracle client directory for thick mode. Read at the first connect and passed to `init_oracle_client(lib_dir=…)`. Outranks `runtime.oracle.client_lib_dir` (P3: the environment is layer 2, and the file is below it); with neither set the platform's own loader decides, which is the ordinary Linux install and needs nothing |
| `SOPULI_OUTPUT` | `text` \| `json` \| `jsonl` |
| `SOPULI_NO_COLOR` / `NO_COLOR` | disable colour — set and not empty, whatever the value. Outranked by an explicit `--color always`; see `03-json-output.md` §1 for the full precedence |
| `SOPULI_DRY_RUN` | force dry-run globally (safety ratchet: no flag turns it off). Set and non-empty is the whole answer, whatever the value — `SOPULI_DRY_RUN=0` means dry-run |

Vault's own `VAULT_ADDR`, `VAULT_NAMESPACE` and `VAULT_CACERT` reach the default
store's `addr`, `namespace` and `tls.ca_file`. They are in P3's layer 2, ranked
*below* their `SOPULI_*` equivalents. `VAULT_TOKEN` is auth material, not a
setting, and belongs to §3a's token chain. `NO_COLOR`, in the table above, and
`TERM=dumb` turn colour off (`03-json-output.md` §1). No other third-party
variable reaches a setting. Some are read for a place to look: the config
file search reads `XDG_CONFIG_HOME`, and on Windows `APPDATA` and
`PROGRAMDATA` (P1); an OCI store reads `OCI_CONFIG_FILE` for its config file;
and `doctor` reads `TNS_ADMIN` to report the wallets and the client. Libraries
read some themselves: the Oracle client reads
`TNS_ADMIN` and `NLS_LANG`, and `httpx` reads `HTTPS_PROXY`, `HTTP_PROXY`,
`ALL_PROXY` and `NO_PROXY` for the HashiCorp store, a webhook and Yopass.
Where a store's `tls:` names no CA, and always for a webhook and Yopass,
`httpx` also takes the CAs it trusts from `SSL_CERT_FILE` or `SSL_CERT_DIR`.
So whoever sets the tool's environment can send its requests through a proxy
of their own, and have it trust another certificate. They can usually set
`SOPULI_VAULT_ADDR` too, so this gives them little more, but it is why a
store's `tls.ca_file` is the place to name its CA: a CA the config names
outranks the environment's (#1852).

**`VAULT_SKIP_VERIFY` is the one exception.** It is read and **refused** with a
config error rather than honoured or silently ignored (ADR-005): it names the
same setting as `vaults.*.tls.verify`, which is under the P3 safety ratchet, and
honouring an unranked environment variable there would let it bypass every
layer the ratchet is supposed to outrank. Refusing loudly means anyone who set
it (Vault's own CLI convention) learns that it did nothing, instead of running
unverified and believing otherwise. No *other* variable reaches `tls.verify`
either, under any spelling — the environment can supply a CA file and cannot
turn verification off.

### Which store is "the active" one

`SOPULI_VAULT__VAULT_DEV__ADDR` says which store it means. `SOPULI_VAULT_ADDR`,
`VAULT_ADDR` and `--vault-addr` do not, and a run touching two vaults has two
active stores and one of each. **They apply to the store `defaults.vault` names**
— with `SOPULI_VAULT` above it, being layer 2 of the same setting — and to no
other.

The alternative, following whichever store the current binding resolved to, is
the `vault_settings:` block C13 rejected, spelled as a variable: it lets a
setting written for dev follow a changed `vault:` into prod.

Where nothing names a default store, the two halves answer differently:

- **A `SOPULI_*` variable or `--vault-addr` is refused** with a config error
  naming the three ways to fix it. It was written for this tool, and §6's own
  argument about `VAULT_SKIP_VERIFY` applies — silently doing nothing is worse
  than either honouring or refusing.
- **A third-party variable warns** and is not applied. `VAULT_ADDR` is exported
  in every shell that has run `vault`, and it was not set for this tool at all;
  failing a run over somebody else's variable would be taking a position on an
  environment the tool does not own. The warning appears in `diagnostics[]`
  as `SOPULI-W038`.

Where the default store is an `oci` store, the same split holds. `VAULT_ADDR`,
`VAULT_NAMESPACE` and `VAULT_CACERT` are HashiCorp's, so they are not applied to
it, and each one set warns with `SOPULI-W038`. `SOPULI_VAULT_ADDR`,
`SOPULI_VAULT__<STORE>__ADDR` and `--vault-addr` aimed at it are refused, with a
message naming the one that was set. A `file` store takes HashiCorp's variables
the same way, and warns the same way, but the tool's own address variables and
`--vault-addr` set its path ([#1415](../decisions/log.md#1415)).

Where `VAULT_ADDR` is applied and the file declares a different `addr` for that
store, the variable wins, as P3 says, and every command that loads the file warns
with `SOPULI-W051`. The message names both addresses. A shell often keeps
`VAULT_ADDR` from other work, and the run would otherwise send its auth material
to that address with nothing said. `SOPULI_VAULT_ADDR` and `--vault-addr` do not
warn: they were set for this tool.

Where `VAULT_ADDR` holds an `@`, the run warns with `SOPULI-W057`. It drops a
plain user name and password and keeps the rest of the address, and it does
not apply the variable where the `@` may be something else. An `@` in
`SOPULI_VAULT_ADDR` or `--vault-addr` is refused (§3a).

`VAULT_NAMESPACE` over a different `namespace` in the file warns in the same way,
with `SOPULI-W052`, because it sends the login and the writes to another
namespace. It warns where the file declares no `namespace` too, because that
means the root namespace. `VAULT_CACERT` over a different `tls.ca_file` does not warn. Another
CA file can only make TLS fail, or verify against another CA, and it sends
nothing to another place ([#892](../decisions/log.md#892)).

### `--vault-addr` — layer 1, and the only flag of its kind

```
$ sopuli config show --vault-addr https://vault-standby.example.com:8200
vaults
NAME       TYPE       ADDRESS                                 NOTE
vault-dev  hashicorp  https://vault-standby.example.com:8200  layered: addr
```

It reaches `addr` and nothing else: the store keeps the `mount`, `kv_version`
and `auth:` the file wrote. Where nothing names a default store it is refused,
in the words `SOPULI_VAULT_ADDR` is already refused in:

```
$ sopuli config show --vault-addr https://vault-standby.example.com:8200
sopuli: no-default.yaml: --vault-addr names no store, and this run has no default one to apply it to
  hint: it applies to the store `defaults.vault` names -- write one, export SOPULI_VAULT=<store>, or address a store directly with SOPULI_VAULT__<STORE>__<KEY>
```

Exit 9. The `NOTE` column says which key was layered and not which layer did it,
which is true of every one of them. Which layer did it is
`config show --explain`'s answer — see *Which layer wrote it* below.

These decisions came with it. The last one keeps it small.

**It addresses the store this section already defines as the active one** — what
`SOPULI_VAULT` or `defaults.vault` names — and is refused where neither does. It
does not follow whichever store the current binding resolved to; that is C13's
rejected `vault_settings:` block spelled as a flag, and it lets an address typed
for dev follow a changed `vault:` into prod. A command line resolving "the
default store" its own way would be a *second definition* of it, one layer above
the first, and the two would agree until the day somebody changed one. It shares
the placement code with the variables so they cannot.

**There is no named form.** A run touching two stores uses
`SOPULI_VAULT__<NAME>__ADDR`; `--vault-addr NAME=URL` would put a third `K=V`
grammar on a command line that has one (`--select`). `--vault-token-file` is the
precedent and is unnamed for the same reason — with one difference worth stating
rather than discovering: a token is plausibly the same across the stores one run
touches and an address is definitionally per-store, so the multi-store case here
really does fall back to the environment rather than merely preferring it.

**There is no `--vault-mount`, `--vault-namespace` or anything else.** One flag
per reach key would repeat, key by key, what `vaults:` already says once. The
case for this one is specific: an **address** is the thing an operator redirects
for a single run — a standby, a test instance, a port-forward — and every other
way to do that outlives the command. `env VAR=… sopuli …` is a clean one-shot on
Linux; PowerShell has no inline prefix, so the same thing is two statements and a
session that remembers it, and P4 makes Windows a supported tier rather than a
best-effort one. That asymmetry is the argument, and it does not generalise to
`mount`, which nobody redirects for one command.

It takes both parser positions, like every global option that is not a safety
flag: both are layer 1, the same person in the same command line, so neither
outranks the other (P3).

### Which layer wrote it

`addr` can be written by many sources, and the `NOTE` column prints the same line
for all of them. A store whose address came from a colleague's exported
`VAULT_ADDR` looks identical there to one an operator redirected on purpose, and *why is this run talking
to that vault* is the first question when a rotation lands somewhere unexpected.

`config show --explain` answers it, as rows in the same `settings` table the
run's own settings appear in:

```
$ sopuli --config layers.yaml --profile standby config show --explain
vaults
NAME       TYPE       ADDRESS                                 NOTE
vault-dev  hashicorp  https://vault-standby.example.com:8200  layered: addr, namespace, timeout_s

settings
  db.connect_timeout_s        = 30                                      [built-in default]
  db.query_timeout_s          = 0                                       [built-in default]
  output                      = text                                    [built-in default]
  profile                     = standby                                 [cli --profile (group)]
  safety.dry_run              = false                                   [built-in default]
  safety.readonly             = false                                   [built-in default]
  vault                       = vault-dev                               [defaults.vault]
  vaults.vault-dev.addr       = https://vault-standby.example.com:8200  [profiles.standby.vaults.vault-dev.addr]
  vaults.vault-dev.kv_version = 2                                       [vaults.vault-dev.kv_version]
  vaults.vault-dev.mount      = kv                                      [vaults.vault-dev.mount]
  vaults.vault-dev.namespace  = acme-dev                                [defaults.vaults.vault-dev.namespace]
  vaults.vault-dev.timeout_s  = 10                                      [defaults.vaults.vault-dev.timeout_s]
```

with `defaults.vaults.vault-dev` writing the namespace and the timeout, the
declaration writing the mount and the KV version, and the active profile
redirecting the address. The other sections of that run's output are elided; the
table is not.

The sources render as `[cli --vault-addr]`,
`[env SOPULI_VAULT__VAULT_DEV__ADDR]`, `[env SOPULI_VAULT_ADDR]`,
`[env_thirdparty VAULT_ADDR]`, `[profiles.<name>.vaults.<store>.addr]`,
`[vaults.<store>.addr]` and `[defaults.vaults.<store>.addr]`. These decisions are
in that table rather than in its layout:

**The rows join the run's table rather than getting a section.** They are
settings of the same chain, merged by the same resolver — and P3's own worked
example of this view is a vault key. A `SOURCE` column on the `vaults` table was
the alternative and loses to the reason `--explain` is laid out by hand: a
truncated `SOPULI_VAULT__…` is useless in exactly the moment the view exists for.
Keeping `NOTE` and appending the layer to it was the third option, and it keeps
the layer while losing the location, which is the half that says what to edit.

**Every key that has a value, not only the layered ones.** `vaults.vault-dev.mount`
gets a row reading `[vaults.vault-dev.mount]` — the file wrote it, there. The
bracket repeats the row name exactly in that one case, which is what that sentence
looks like rather than noise: without it, an absent row would mean either *nobody
wrote this key* or *only the declaration did*, and a provenance view that cannot
separate those two answers the question it exists for with a shrug.

**The store is concrete.** The registry's key is `vaults.*.addr`, with `*`
standing for every store at once, and that is not something anybody can act on.
The row names the store, which makes it character-for-character the config key to
grep for.

**`auth:` gets no row.** It is replaced whole rather than resolved key by key
(`sopuli/config/vault_layers.py`), so no layer *won* a key and there is no
provenance to report; `NOTE` still says `layered: auth`. It is also the one part
of a store entry that addresses credentials, and a section whose every value is a
setting is not where those belong.

`vaults.*.<key>` is the name the resolver is **asked** with — §9's registry is a
literal, so a store's settings are one entry with `*` where the name goes — and
it is not a name anybody can be told. The ratchet note under a defeated
`tls.verify`, and the warning every command that loads the file emits, both name
the concrete store. The name is replaced once, where the merge happens, not in
either view — one sentence spelled two ways, three
lines apart, is the defect §9's single resolver exists to make impossible.

`config show --output json` carries the same answer for a consumer, as
`config.vaults[]` — see `03-json-output.md`. It is there in **both** shapes,
`--explain` and `--resolved`, so a script can find out which vault a run would
talk to.

### Naming a store in a variable

A store's name becomes a variable segment by upper-casing it and writing `-` as
`_`, since a hyphen is not legal in a variable name. That mapping is not
injective: `vault-dev` and `vault_dev` are both `VAULT_DEV`. Where a file
declares both and the ambiguous variable is **set**, it is refused, naming both
stores — never resolved by picking one. Declaring both is legal on its own; the
ambiguity is not real until something depends on it.

Anything under `SOPULI_VAULT__` that addresses no declared store's setting is
refused the same way, whether the store name is wrong, the key is, or the store
was renamed. That prefix is this tool's namespace, and invariant 5 already says a
variable cannot address a store the config does not declare.

### Set, unset, and empty

**Set-but-empty counts as unset**, so a CI job can clear an inherited variable
without unsetting it. This is the `NO_COLOR` convention the tool already follows
for `SOPULI_NO_COLOR`, applied to the whole table.

**A safety variable's value is not read at all** — presence is the answer.
`SOPULI_DRY_RUN=0` means dry-run, which is deliberate: under the ratchet nothing
can turn a safety setting *off*, so a variable that parsed `0` / `false` / `no`
would be one that looks like it disables dry-run and cannot. That is worse than
either reading on its own.

Implemented in `sopuli/settings/sources.py`, which converts the table into
contributions for the resolver. `SOPULI_CONFIG` is not there — file discovery is
a different chain (§9a) — and neither is `SOPULI_NO_COLOR`, because colour is
settled with TTY detection rather than by precedence.

The vault variables that name a setting *of* a store are the other exception:
they live in `sopuli/config/vault_env.py` and join the merge in
`sopuli/config/vault_layers.py`, because a store's settings belong to the store
rather than to the run and that merge is where the file's own layers already
meet (C13). `SOPULI_VAULT` stays in `sources.py` with the rest — it names a
store, and which store a run defaults to *is* a setting of the run, reported in
`invocation.options` like every other. `SOPULI_VAULT_TOKEN` and `VAULT_TOKEN`
are in neither: a token is auth material, resolved by `sopuli/material.py`, and
must never be reported as a setting (ADR-007).

### What is *not* overridable

- `accounts` / `applications` — which accounts are mastered where. Changing that
  from the environment would make the audit trail meaningless.
- `secret` / `secret_template` — same reason, and it is the mistake with the
  worst consequences.
- `policies.*.password.*` — a weaker password policy must be a reviewed change.
- `targets.*.environment` — you cannot relabel prod as dev to skip confirmation.

---

## 7. SecretRef syntax

A SecretRef addresses a value **in** a vault. What the *vault itself* is
authenticated with is a MaterialRef (§3a) — a different, smaller type, because
that material is what you need before you have a vault to address anything in.
Nothing in this section applies to it: no vault prefix, no qualifiers, no tokens.

One string addresses a value in any backend:

```
[<vault>:]<path>[#<field>][/<json-pointer>]
```

| Example | Resolves to |
|---|---|
| `apps/orders/prod/db/ORDERS_APP` | whole secret (scalar or single-field) — a **read** address; see below |
| `apps/orders/prod/db/ORDERS_APP#password` | field `password` in the KV secret |
| `vault-dev:apps/orders/prod/db/creds#password` | explicit vault |
| `tenants/beta#DB_CREDENTIALS/acme_web_user` | one entry in a JSON map held in one property — the layout in §2 |
| `apps/orders/prod/db/creds#password@version=7` | pinned version (read-only contexts) |
| `apps/orders/prod/db/creds#password@stage=pending` | staging label (emulated in the payload; on an `oci` store, a native version stage, and the path is one OCI name such as `orders-prod-db-creds`) |

### Parsing it

Implemented in `sopuli/config/secret_refs.py`, and parsed when the file is read
rather than at the first rotation — §1 calls the account→secret binding the
safety-critical part, and the failure at the far end of a malformed ref is a
password written where the application does not read it.

**Resolving** one — turning a parsed ref plus a stored document into a value, and
back — is `sopuli/store/credentials.py`, and it is a separate layer on
purpose: the address is decided when the file is read and the document is not
touched until something connects. Two things it settles that the grammar above leaves open. The
value has to be a **string**: a ref landing on a map has addressed the wrong
depth, typically the container rather than the account inside it, and that is
refused rather than wrapped and passed on to `ALTER USER`. And a ref that finds
**nothing** — no such field, no `pending` staged for this account, no document at
all — resolves to nothing rather than failing, because UC-1 §3's state model
reads all of those as one state.

Three ambiguities have to be settled to parse the grammar at all. Each is
settled the way that keeps a realistic ref working:

| Written | Read as | Why |
|---|---|---|
| `vault-dev:path`, `vault:x` | vault prefix | a `:` **before the first `/` or `#`** |
| `tenants/beta#DB:extra` | part of the field | otherwise this names a vault called `tenants/beta#DB` |
| `apps/user@example.com/db` | part of the path | an `@` starts a qualifier only when what follows contains `=` |
| `creds#password@versio=7` | **error** | a misspelt qualifier would otherwise become field text and address a different secret |
| `#DB_CREDENTIALS/a/b` | field `DB_CREDENTIALS`, pointer `/a/b` | a field name is one segment; the rest addresses into its document |

A pointer is an RFC 6901 pointer, so `a~1b` is the single key `a/b` and `~0` is a
literal `~`. An empty segment (`#DB/`, `#DB/a//b`) is refused: the RFC allows a
key named nothing, and a credential store has no such key, so it is a stray `/`.
A `~` that is not `~0` or `~1` (`#DB/a~2`, a trailing `~`) is refused too, as the
RFC requires. Decoding it anyway would give `a~2` and `a~02` one key. The check
runs on the template as written and again after placeholders are filled in, so a
`~` that a label brings into the pointer is refused where the template is written.
So is an escape split across a placeholder, such as `#DB/x~{n}`: write the whole
escape in the template. A `~` that a name brings is refused earlier, by the name
rule below.

A path may not hold a `.` or `..` segment ([#344](../decisions/log.md#344)), and
it may not hold `?`, `%`, a backslash, a control character (C0, DEL or C1), or
a lone surrogate, which YAML's `\ud800` escape loads as and no store can hold.
In a URL a `?` starts a query, so `apps/acme?x/db` would read `apps/acme`, and
a `%` lets `%2e%2e` reach the server as a `..` that the segment check never saw.
Both rules apply to a vault's `mount`, to an auth `mount`, and to
`reset_records.prefix`, because each goes into a URL too: `mount: kv/../sys`
would reach `sys/`. A mount and a prefix may not hold `#` either, since in a URL
it starts a fragment; a ref's path cannot hold one, because `#` starts its
field. The HashiCorp backends also percent-encode each segment of a path, so
none of these characters changes which document they address. The characters
are refused all the same, so the operator learns at load time, and the refusal
names the key it was read from. `normalise_path` refuses them again, except
`#`, for a path that arrives from the command line, such as `lock break`.
`lock status` skips a listed lock record whose path it refuses, with a debug
line: only a record written by hand can have one, and the tool could not read or
break it. A reset-record path may hold `#`: an Oracle common user's name starts
with `C##`, so its record is at `<prefix>/<target>/c##<name>`, and the encoding
sends it whole.

Only `version` and `stage` are qualifiers, and only one may appear — a pinned
version and a stage select the same secret two different ways and nothing says
which would win.

### The qualifier vocabularies (C14, decided)

Both vocabularies are the **tool's**, and both are checked when the file is read.
Not the backend's: OCI's rotation states are a fixed set Oracle defines rather
than labels anybody may invent, and both stores in scope number versions with
integers — so carrying an unknown value through to the store would buy nothing
and move a typo to rotation time. That is the same reasoning as the paragraph
above: a ref is parsed when the file is read precisely because the failure at the
far end of a malformed one is a password written where nobody reads it.

| Qualifier | Accepted | Refused |
|---|---|---|
| `@version=` | a whole number from 1 upwards | `@version=v3-beta`, `@version=0`, and `@version=007` |
| `@stage=` | `current`, `pending`, `previous`, in any case | anything else, including `latest` and `deprecated` |

- **Stages are the three states UC-1 §3 names**, matched case-insensitively and
  normalised to lower case. Case-insensitively because OCI writes `PENDING` and
  that is the spelling somebody copies out of the console; normalised because one
  spelling should reach the store, and each backend maps *from* it — to OCI's
  upper-case rotation states, or to the payload's JSON fields on a store with no
  native staging.
- **Three of OCI's five, deliberately.** `LATEST` is an upload-ordering artefact
  with no counterpart in a payload of JSON fields, so there is nothing to emulate
  it with; `DEPRECATED` names a *set* of versions rather than selecting one, so
  it is not a selector at all. Note also that an OCI version may hold several
  states at once — a new secret is both `CURRENT` and `LATEST` — so `@stage=`
  selects a version rather than identifying one.
- **Versions start at 1**, because KV v2 reads version 0 as "the latest version"
  while OCI numbers from 1, and a ref that meant two different things depending
  on where it resolved would be a rotation reading the wrong password. The
  current version is `@stage=current`, or no qualifier at all.
- **A qualifier value may not contain a `{token}`.** Templates parse through the
  same grammar (below), and a version or stage that varied per target would have
  one rotation reading a different generation on each of them.

Normalising costs one thing, and it is the only thing: a ref whose stage was
written in upper case does not render back byte-for-byte. `@stage=PENDING` comes
out of `config show` as `@stage=pending`. The trade is worth it, because two refs
that differ only in the case of a stage compare equal — which is what
"addresses the same secret" ought to mean.

That it stays the *only* thing is why `@version=007` is refused rather than read
as 7: upper case has a source, since OCI spells its rotation states that way, and
padding has none, so accepting it would be canonicalising for nothing.

The **run document** types the same two fields (`secret_ref.version` as an
integer, `secret_ref.stage` as this closed lower-case enum), so the config layer
and the JSON contract agree by construction. One difference between the two is
deliberate: `vault` is optional in a written ref and **required** on an emitted
`secret_ref`. §7 describes the ref as written, where the prefix may be left to
the resolved store; the schema describes it after resolution, where the store is
always known and a plan that named a secret without naming its store would make
the audit record unreadable without re-deriving precedence.

**Templates** in `secret_template` expand from labels and built-ins:

| Token | Meaning |
|---|---|
| `{account}` | database username as written |
| `{account_lower}` / `{account_upper}` | case-normalised |
| `{user}` | on a MySQL or MariaDB target, the account's user, before the last `@`; elsewhere the whole account name |
| `{host}` | on a MySQL or MariaDB target, the account's host, with `%` written as `any` and `_` as `one` |
| `{target}` | target name |
| `{env}` | the target's `environment` |
| `{container}` | Oracle PDB / container name |
| `{application}` | application entry name (empty in the inline form) |
| `{<label>}` | any label on the target, e.g. `{tenant}` |

A built-in wins over a label of the same name: the built-in is specified here and
a label is whatever somebody typed. A target with no `environment` supplies no
`{env}`, and one with no container no `{container}`, so a template using either
against such a target fails to render rather than rendering short — §10's rule,
applied to refs. `{application}` is the one documented exception, and is empty
rather than missing in the inline form.

`{user}` and `{host}` keep a MySQL account's `@` and its host's wildcards out
of a vault path ([#1202](../decisions/log.md#1202)). `acme_app@10.%` renders
`mysql/{host}#DB_CREDENTIALS/{user}` as `mysql/10.any#DB_CREDENTIALS/acme_app`,
and `acme_app@%` as `mysql/any#DB_CREDENTIALS/acme_app`. Only a MySQL or MariaDB
target supplies `{host}`. On another target a label called `host` fills it, and with
no such label the ref is refused, naming the target.

A template parses as the ref it will expand into: the punctuation that gives a
ref its shape is literal, and the tokens sit inside the parts. So
`tenants/{tenant}#DB_CREDENTIALS/{account}` is checked structurally at load. A
token's *value* is known only when the ref renders, and it goes in as written.

A name whose value contains `/` or `#` is refused when a ref uses it
([#935](../decisions/log.md#935)). The names are `{account}`, `{account_lower}`,
`{account_upper}`, `{user}`, `{application}`, `{container}` when the target has
an Oracle container, and `{host}` on a MySQL or MariaDB target. MySQL and MariaDB accept a
netmask as a host, as in `acme_app@10.0.0.0/255.0.0.0`, so that account cannot go through
`{host}`. The account `acme/web` in `#DB/{account}` would store its
password under `acme`, then `web`. The account `ACME#WEB`, which Oracle allows
unquoted, in `apps/acme/{account}` would address the document `apps/acme/ACME`
and its field `WEB`. The error names the placeholder and its value. A common
user's name starts with `C##`, so it cannot go through a placeholder at all:
declare it in an application entry of its own with a literal ref. A name the
template does not use is not checked. Neither is `{target}`, `{env}` or a label,
a label called `container` included: whoever writes the template chooses those
values and where they go, and may mean a level.

A name is also refused where one of its characters does a separator's job
([#940](../decisions/log.md#940)): a `~` in the pointer, which starts an escape
(`acme~1web` would be the key `acme/web`); a `:` that names a vault, as a leading
`db:` does; and the `@` or `=` of an `@version=` or `@stage=` qualifier. The same
character where it does no job is allowed, such as `acme:web` mid-path, `acme~web`
in the path, or an `@` with no `=` after it. Two names that make a qualifier
between them are refused too. The parser reports any other fault, quoting the ref
as rendered.

Rule: a template must resolve to **one** secret per (account × logical scope). If
an account exists in eleven PDBs and the template mentions no distinguishing
label, all eleven share one password — legal and often intended, but the plan
output states it explicitly so it is never accidental.

"States it explicitly" is `config show --resolved`'s **shared secrets** section
and the run document's `shared_secrets`, which report both ways a document can
be shared: the targets bound to it, and the accounts whose credentials it holds.
One document per application is the default (Q7), so the second is common. They are read
from the file rather than from the store, so the answer is available offline and
is the same on two runs of the same command.

**A shared password has one policy.** Where several bindings resolve to the same
field and pointer in the same document, they hold one password, and the tool
refuses the file if they resolve to different policies
([#830](../decisions/log.md#830)). Two shapes produce it: an `overrides:` entry
that sets `policy:` for some of the targets, and a second application entry
that declares the account with the same ref and another policy. One stored
password cannot follow two policies. `creds generate` could draw it against
only one, and `creds check` would report it against the other on every run. To
give targets different policies, give each its own secret, with a target label
such as `{tenant}` in the ref.

**A password belongs to one account.** Two different accounts whose refs land
on the same place in a document, or on places where one contains the other, are
refused, whichever entries declare them ([#841](../decisions/log.md#841)). §10
lists the rule.

**An application's ref must have somewhere to stage into.** Where the
store emulates the three stages in payload fields, `pending` and `previous` are
keys *beside* the container, so two refs that parse perfectly well still cannot
be rotated:

| Refused | Why |
|---|---|
| `apps/orders/prod/db/creds` | no field: nowhere to put `pending` and `previous`. The "single-field" reading in the table above only holds until the first rotation, which makes the document three-field |
| `tenants/beta#pending/{account}` | the container is a key the rotation mechanism owns. `pending`, `previous`, `origin`, `rollover`, `reached`, `policy_flags`, `rotated_at`, `rotated_by`, `policy`, `targets`, `generated_at` and `generated_by` are all reserved; `current` is not, because the ref already points at it |

Both are refused **while the file is read** rather than at the first rotation —
§1 calls this binding the safety-critical part, and invariant 4 wants a command
that cannot succeed to fail before it has written anything. The check runs per
binding in `sopuli/config/bindings.py`, on the *rendered* ref, which is what lets
it be exact about two things a check on the written template could not be: the
tokens are already substituted, and the store is known.

**And no two accounts may stage into the same place.** The rule above is
about a ref with *nowhere* to stage; this one is about a set of refs that all
have the same somewhere:

```yaml
accounts: [acme_web_user, acme_batch_user]
secret_template: "apps/acme/db#{account}"     # a FIELD per account, no pointer
```

That renders to a distinct ref per account, so it passes every check that looks
at one ref at a time — and then the mirror rule puts *both* accounts' `pending`
at the document root, because neither ref has a pointer for the stage to follow.
One document, one `pending`, two passwords: the merge keeps whichever was written
last, so one account's new password is lost and the other's is given to both.

The shared layout wants a pointer per account — `#DB_CREDENTIALS/{account}`, the
spelling §2 uses — which addresses the stage per account and merges cleanly. The
broken form is one character away from it, which is why this is refused rather
than reported.

It is a property of the **set** of bindings for one document rather than of any
single ref, so it runs once every binding exists; that is still load time, and
still before a command has done anything. A binding whose store C15 completes
later (§6) has no known backend while the file is being read, and the rule below
is why that matters. For such a binding the rule runs when a run that needs the
store supplies it. It counts every binding in a document the run stages into,
not only the ones the selectors kept: two accounts that share a root `pending`
collide across two runs as well as in one. An account left out is given the run's store, because a
later run of it may use that store. `sopuli/generate.py` keeps the same guard at
the write boundary.

**The rules apply on `hashicorp`, `file` and `oci` stores.** OCI stages
natively (P2's `staging_labels` row), and the rules still apply there, for two
reasons. A version's content holds the password beside the stamps that
describe it, so a rotated OCI ref names a field. And a document that holds more
than one account stages in payload fields even on OCI (UC-1 §3), so the reserved
keys and the collision rule matter there too.

**An application's ref on an `oci` store is the OCI secret name, exactly.** Its
path is one name of letters, digits, `-`, `_` and `.`, with no `/`. Names are
case-sensitive. OCI allows 255 characters, and a ref may give at most 242: its
lock record is named `sopuli-locks.<name>`, which must fit too. A ref may not
name a secret starting with `sopuli-locks.`. So `acme-prod-db#password`
works and `apps/acme/prod/db#password` is refused when the file is read. ESO and
other readers find an OCI secret by name, so the name must be the one the
operator wrote. Translating `/` into a character OCI allows would let two paths
name one secret. The limits were measured (`oci-name-rules` in
[`../README.md`](../README.md) §*Verify before implementing*). Reasons:
[#1137](../decisions/log.md#1137).

**What the tool reads from an OCI secret.** It reads the way External Secrets
Operator does, by name, so it sees what an application sees. The content must
be a JSON object; a secret holding plain text or any other JSON value is
refused, naming the secret. A secret the tool did not create, by Terraform or
by hand, is used as it is when its content is a JSON object
([#1138](../decisions/log.md#1138)). `@version=N` names OCI's own version
number. The tool lists the secrets in the store's compartment, and leaves out
a secret being deleted. OCI answers "not found" for a secret the principal may
not read, so a secret that is listed and cannot be read is refused, never
taken as absent.

**What the tool writes to an OCI secret.** A secret that does not exist is
created in the store's compartment, encrypted with its `key_id`, so the
tool's principal needs IAM permission to manage secrets in that compartment
and to use that key. Each write adds a version that becomes current. The
secret's metadata keeps the tool's write counter under `sopuli_cas`, and
every other metadata key is kept as it was. A write is a compare-and-set: the
counter must match what the run read, and OCI refuses the update if the secret
changed since, so a second writer makes the run stop rather than be
overwritten. OCI has no merge patch, so a document shared by several accounts
is read, changed and written back under that compare-and-set. After a write,
OCI keeps the secret busy for about 20 seconds, and a read meanwhile returns
the old content (`oci-read-while-updating` in
[`../README.md`](../README.md)). So each write waits until the secret is ready
again, under the spinner on a terminal, and each wait is bounded by the
store's `timeout_s`. If the wait gives up, the error says the write was made.
OCI's ETag also moves once more a few seconds after a secret is ready, with
nothing in it changing (`oci-etag-settle`). So when OCI refuses an update as
stale, the store reads the secret again: if it is still ready and its metadata
and current version are the same, no write was accepted in between, and the
update is sent again with the new ETag, at most three more times. A name still
held by a secret scheduled for deletion cannot be used again until OCI deletes
it. `creds generate` and `rotate` refuse a run that would create such a secret
before they take the lock, and a create that meets one anyway says so. They
and `apply` also refuse a run whose lock record, `sopuli-locks.<name>`, such a
secret holds, because taking the lock would create it (#1188).

**The lock on an OCI store.** The advisory lock on a secret `acme-db` lives in
a secret the tool creates, `sopuli-locks.acme-db`, in the same compartment.
Its content is `{}`; the lock record is in its metadata, under
`sopuli_record`, so taking and releasing the lock adds no version
([#1152](../decisions/log.md#1152)). OCI has no setting that makes a secret
refuse a write without a compare-and-set, as HashiCorp's `cas_required` does.
Only IAM keeps other writers off a secret, so grant the right to manage
secrets in the store's compartment to the tool's principal alone. Every run
that takes a lock on an OCI store reports `SOPULI-W019` for each lock path, to
say so. The whole metadata map is limited to about 5,100 characters
(`oci-metadata-limits`), and the tool refuses a write that would pass that
before it is sent.

**Stages and versions on an OCI store.** A secret that holds one account's
credential uses native staging (UC-1 §3): its pending password is an OCI
version in the PENDING stage, and promoting it makes it CURRENT and the old
CURRENT PREVIOUS, in one call that also replaces the secret's metadata. A
secret that holds several accounts keeps `pending` and `previous` as fields in
its current version, as on HashiCorp. Which one a secret uses follows from the
accounts the config declares for it, so a change that moves a secret between
the two while it holds a live pending is refused. The tool never
promotes a DEPRECATED version, though OCI would. A secret holds at most 30
versions, not counting those scheduled for deletion, and OCI removes none by
itself (`oci-version-limit`). So when OCI refuses a write or a stage as over
that limit, the tool schedules the deletion of the secret's oldest DEPRECATED
version, two days ahead, which frees the place at once, and sends the write
again ([#1153](../decisions/log.md#1153)). A write that fails for any other
reason deletes nothing. It never touches CURRENT, PENDING or PREVIOUS, so a
rollback still works. A full secret with nothing DEPRECATED is refused. So is
a write whose room would be made by deleting a version a ref in the file pins
with `@version=N`, application or admin, since that ref would stop resolving
(exit 9). The store refuses both at the deletion, whatever a plan saw.

`creds generate`, `apply` and `rotate` also check each secret they will write
before they take the lock (#1159). They count the versions each run may add: a
stage adds one, a promotion in payload fields adds one, and a native promotion
adds none, so `rotate` on a shared secret adds two. `apply` counts only a
document with something to promote, and `rotate --max-age-days` only a due one.
`creds generate` writes every document it plans exactly once, so it refuses
such a write before the lock. So does `rotate`: it changes the databases before
it promotes, and a promotion the store refused would leave it half done.
`apply` may write fewer documents than it plans, since a narrowed run withholds
its promotions, so it reports such a write as `SOPULI-W059` and leaves the
refusal to the store.
Otherwise the plan and `--dry-run` report `SOPULI-W059` naming the versions the
writes may delete, and the run reports it again for each version a store did
delete.

For a binding whose store a profile or `SOPULI_VAULT` supplies, these checks and
the collision rule run when the run completes the store, before any command
reaches it. They cover the bindings the run selects; a binding a selector leaves
out is not the run's to refuse. An `admin.auth.secret` ref on an `oci` store
must be an OCI secret name too, checked before the store is opened. It is only
read and never locked, so it may use all 255 characters (#1145).

None of this constrains a ref that is only ever *read*. An `admin.auth.secret` is
a credential the tool authenticates with and never rotates, so the whole-secret
form stays exactly as the table above describes it.

**A ref's own `vault-name:` prefix is resolved here too**, against the same
declared set and with the same message as every other dangling name (§10). It is
checked at this point rather than with the others because it is the only one that
is not readable until the ref has been rendered — the rest are plain keys, while
this one sits inside a template. It matters for the reason §10 gives about store
names generally, with one turn of the screw: an entry's `vault:` that names
nothing falls back, whereas a **prefix wins outright**, so a typo there produces a
binding pointing at a store that does not exist — or one that later exists and
belongs to somebody else.

**Writing into a shared JSON document.** One secret per application with a field
per account is the **documented default** (Q7; the payload shape
is `../use-cases/uc-01-app-credential-sync.md` §3). One secret per account stays
fully supported — it is the same code path with one account in the map.

Where several accounts live in one property (`DB_CREDENTIALS` above), the tool
must not clobber siblings. On KV v2 it uses a JSON merge patch, falling back to a
check-and-set read-modify-write; a concurrent change aborts the write rather than
overwriting. Sibling properties in the same secret — application settings and the
like — are never touched.

**What triggers the fallback** is either of two things, and neither is a
failure. A store with no merge-patch endpoint — KV v1 — is answered by
`supports()` before anything is sent. A Vault **policy** granting `update` and
not `patch` is not: `patch` is a capability of the mount, while whether this
token may call it is a question no capability set can answer, so it is discovered
by asking and the 403 on that one verb is read as "use the other mechanism". A
403 on any other verb keeps its ordinary meaning. If the token really was bad,
the fallback's own read fails with the refusal it deserves — one wasted round
trip, never a silent success.

**A 401 on the PATCH does not trigger it.** In front of some Vaults, a proxy or a
web application firewall (WAF) blocks the PATCH method and answers 401 itself,
while it lets GET, POST and DELETE through. Vault never sees the request. The run
stops with an authorization error, exit 6. When the 401 is not in Vault's own
format, an object with an `errors` list, the message says so, and the hint names
`merge_patch: false`. On Vault 2.0.4 every refusal was a 403 with that list, for
an invalid, revoked or missing token and for a policy that denies the path or the
verb. The tool does not fall back on the 401, because a body's shape is a guess
and the config is a statement. A **403** on the PATCH does fall back, whatever
its body, because Vault's own 403 there can be a policy without `patch`. A 401 or
403 on any other request that is not in Vault's format gets the same "not in
Vault's format" message, with a hint about a proxy and about the token. For such a
store, write `merge_patch: false` on its `vaults:` entry. Then `supports()` has
no `merge_patch`, and every write goes straight to the read-modify-write under
compare-and-set. It is the same mechanism as the fallback, and the run reports it
the same way. A profile can set it too, for a network where only some machines
are behind the proxy. Reasons: [#904](../decisions/log.md#904).

**A listing is a `GET`.** Such a proxy may block the `LIST` method too. So the
tool lists a path with `GET <path>?list=true`, as the `vault` CLI does, and
never sends `LIST`. Vault answers the two in the same way, so this needs no
setting. The token still needs the `list` capability on the path. Three
commands list: `lock status`, `vault orphans` and `report history` (#1882).

**The run says which mechanism it used**, per UC-1 §3, and that reporting is
load-bearing rather than informational: under a merge patch a sibling account's
password is never read into the process, and under the fallback the whole
document goes out. Equally safe against a concurrent writer, and not equally
narrow.

Aborting is a rule, not caution. A mutating run holds the advisory lock on the
**path** (Q2), so no other run of this tool can be writing that document. A
compare-and-set conflict therefore means a *foreign* writer — somebody at a vault
CLI. Re-reading and merging over them is exactly the read-modify-write that
rewrites fields belonging to accounts nobody selected, which invariant 5 exists to
prevent. So the write is abandoned and reported; it is never retried into a
document that moved underneath it.

The same reasoning gives the read side its rule: **keys the tool does not
recognise are preserved verbatim**, never dropped and never rebuilt from config.
A document is edited, not regenerated.

---

## 8. Password charsets

The alphabets are `sopuli/config/charsets.py`, which is §8's table as characters
rather than as prose; generation and validation are `sopuli/passwords.py`.

**To see what a policy actually produces**, `sopuli policy sample NAME` draws from
it offline — no vault, no database, nothing stored. It reports each sample's
length, its byte length in an encoding you name, and its composition; `--reveal`
prints the passwords themselves. A sample is not a credential: nothing
authenticates with it and it is never stored (`03-json-output.md` §4). That is
the answer to the questions this
section raises and cannot settle on paper: whether a `custom` charset renders what
was meant, and whether the shape survives a connect string or a `.env` file.

| Name | Contents | Notes |
|---|---|---|
| `alnum` | `A–Z a–z 0–9` | safest; no quoting anywhere |
| `alnum_safe` | alnum + `_ # - . + = ~` | avoids shell, connect-string and SQL-quoting hazards; quote it in a JDBC URL. **Default.** |
| `printable_ascii` | printable ASCII except space **and except `"`** | requires quoted identifiers; breaks a shell, a `.env` file, a connect string and an unquoted JDBC URL on the characters below |
| `custom` | explicit `allow:` string | you take responsibility; at least 10 distinct characters (see *The floor every policy meets*) |

`printable_ascii` names the `"` exclusion rather than leaving it to the rule
below, because an alphabet containing a character every password is rejected for
would produce nothing but candidates that are thrown away.

`alnum_safe` has no `$` and no `^`. A POSIX shell expands `$`, unquoted or in
double quotes, and Docker Compose expands it in a `.env` file, so `aB3$xy_9`
arrives as `aB3`. Windows `cmd.exe` reads `^` as its escape character, so
`set PW=aB3^xy_9` sets `aB3xy_9`. Reasons: [#742](../decisions/log.md#742).

**Where a password survives.** `tests/test_password_paths.py` sends passwords
through the paths an operator uses and checks what arrives. Passwords from
`alnum` arrive unchanged on every path, with no quoting. Passwords from
`alnum_safe` do too, except in a JDBC URL, where the password must be in double
quotes. The `printable_ascii` characters in this table change or refuse the
password, in at least one position:

| Path | Read by | `printable_ascii` characters that break it |
|---|---|---|
| shell | `sh`, an unquoted assignment `PW=…` | ``$ & ' ( ) ; < > \ ` |`` |
| `.env` file | Docker Compose | `$ '` |
| connect string | SQL\*Plus, `CONNECT user/…@dsn` | `& ( ) / @` |
| JDBC URL, unquoted | Oracle JDBC thin driver, `jdbc:oracle:thin:user/…@//host:port/service` | ``' , - . / ? @ \ ` { | }`` |
| JDBC URL, quoted | the same driver, `jdbc:oracle:thin:user/"…"@//host:port/service` | none |

The unquoted JDBC URL refuses `-` and `.`, which are in `alnum_safe`. The driver
fails the connection with ORA-17067, "Invalid Oracle URL specified". **An
application that puts an `alnum_safe` password in an unquoted JDBC URL can work
for several rotations and then fail.** The failure comes after the rotation
has set and promoted a password that contains `-` or `.`, at the application's
next connect. About half of all 24-character `alnum_safe` passwords contain one. In
double quotes, every `printable_ascii` character logs in. Reasons:
[#743](../decisions/log.md#743).

A **class** is `upper`, `lower`, `digit`, or `special` — where `special` is
everything else in the alphabet. That is what makes `require: { special: 1 }`
answerable for `charset: custom`, whose alphabet is whatever somebody typed.

Independent of charset:

- `first_char: alpha` — an unquoted Oracle password may not start with a digit
- max byte length from the target (30 vs 128), computed in the **database
  character set**, not in characters. `length:` counts *characters*, so the two
  are separate numbers and the byte limit travels with the encoding it was counted
  in — 30 bytes is 30 characters in `WE8MSWIN1252` and as few as 7 in `AL32UTF8`.
  Where no target could be reached, an Oracle target has no byte limit to
  apply, and the run says so rather than assuming one (UC-1 §4). On
  PostgreSQL, MySQL and MariaDB the limit is the product's, so it applies
  without a connection
- passwords containing `"` are rejected outright — Oracle quoted identifiers have
  no escape for it (see `02-oracle-privileges.md` §4) — as are control characters,
  `CHR(0)` included
- the target's verify function: generate → validate → on rejection (ORA-28003, or
  ORA-20xxx from the function) retry with a new candidate up to N times, then
  fail with the server's message intact
- `PASSWORD_REUSE_TIME` / `PASSWORD_REUSE_MAX` — never retry blindly on ORA-28007

### `account:` — what the tool may do to the account itself

Separate from `password:` because it is a different question. `password:` says
what a credential must look like; `account:` says which of UC-1 §5's non-password
attributes this run may enforce.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `unlock_if_locked` | bool | `false` | `apply` issues `ALTER USER … ACCOUNT UNLOCK` for a locked account before setting its password |
| `profile` | string | — | the profile this account is to sit on. `apply` issues `ALTER USER … PROFILE …` where the account is on a different one |

**The list is closed.** UC-1 §5 also considered `PASSWORD_EXPIRE` handling and
default/temporary tablespaces, and neither is a key here. `PASSWORD_EXPIRE`
handling is not an operation this use case has — clearing an expiry is what
`apply` already does, and expiring one deliberately breaks an application
account — and default/temporary tablespaces belong to UC-4, provisioning
(`../use-cases/uc-04-user-provisioning.md` §3), because
assigning one moves no existing segment and so is a half-change during a rotation
and the right thing during a create. UC-1 §5 has the argument for both; the
roadmap in `docs/README.md` has the use cases they went to.

A third key here would be a decision rather than an implementation detail.

**Each key needs a capability on the target** (P1). `unlock_if_locked` needs
`account_lock_state`, and `profile` needs `profile_management`. `apply` and
`rotate` refuse, at plan time with exit 5, a target that an account with such a
policy is bound to and that lacks the capability. The refusal names the
capability, the target and the key (invariant 4). A PostgreSQL cluster reports
neither: `NOLOGIN` is not a lock, and it has no password profiles. So bind its
accounts to a policy without the key. On Oracle, `profile_management` needs the
grant on `DBA_PROFILES` (`02-oracle-privileges.md` §2), so the refusal names a
missing grant before it suggests dropping the key. The check reads each such target once, sharing that login with
`require_encryption`'s, and `--dry-run` reads it too, so the preview refuses
what the run would. A target it cannot reach is asked again on the connection
that would enforce the attribute.

**`profile:` is a name, and which profiles exist is a property of each target.**
It is resolved against `DBA_PROFILES` and used in the spelling the dictionary
gives back, for the reason `02-oracle-privileges.md` §4 gives about account names:
an Oracle quoted identifier is case-sensitive, so a file writing `acme_app_prof`
would otherwise address a profile no database has. A target that has no such
profile is a pre-flight finding and, failing that, a refusal for that account —
never an `ORA-02380` part way through an estate.

**The tool assigns a profile and never creates or alters one.** `ALTER PROFILE`
edits a shared object, so it reaches accounts nobody selected; §3 of
`02-oracle-privileges.md` keeps the privilege off the service account, and Q4
decided it: never, in any credential-sync verb. UC-4, provisioning, never creates
or alters one either. Its `user apply` gives a new account the profile named
here, and adds no profile key of its own
(`../use-cases/uc-04-user-provisioning.md` §3).

**Naming a profile and naming a `--strategy` in one run is refused** where the
assignment would actually move the account. A profile decides whether a rotation
opens a rollover window, so a regime judged against the profile an account is
leaving is a regime judged against the wrong thing — see UC-1 §5.

**Every one of them is opt-in and off by default, and that is the rule rather
than a default.** A tool that unlocked an account because it found one locked, or
moved it to a profile because a policy named one, would be making a change nobody
asked for during a credential rotation — which is the worst moment in an estate
for a surprise. Omitting the key and writing `false` therefore mean the same
thing, and a policy that declares no `account:` block at all means it too.

An estate that declares no policy is unaffected: applying a password has never
needed one, and reading these attributes does not make a policy a precondition —
which is the one way this section could have broken a working config.

### The floor every policy meets

A policy is refused when the file is read if its `length:` is below **12**, or
if its alphabet has fewer than **10** distinct characters. The alphabet is
counted after `"` is removed. All three named charsets have more than 10
characters, so the second rule refuses only a short `allow:`. The message names
the policy, the value and the floor.

The floor is the same for every policy, and no setting lowers it. A site with a
legacy account that needs shorter passwords cannot manage that account with the
tool. Nor can a policy whose `custom` alphabet has characters of 3 bytes or more
in the database character set be used on a release before 23: 12 such characters
are at least 36 bytes, over that release's limit of 30. The draw refuses it on
that target, as it refuses any policy over the limit. Reasons:
[#866](../decisions/log.md#866).

### `length` has no default

There is no built-in password length. A policy that does not declare one is legal
— nothing has to generate from it — but generating **refuses**, naming the key to
add. §8 names a default charset and deliberately no default length: which charset
is safe is a property of Oracle, while how much entropy every credential in an
estate gets is a decision about that estate, and a credential tool choosing it
quietly is the opposite of a reviewed line in a file. If a built-in is ever wanted
it belongs in P3's layer 6, where `config show --explain` can attribute it.

### Generation, and what "compliant" means

One definition, used twice. `creds generate` draws candidates from a CSPRNG and
keeps the first compliant one; `creds generate --from-stdin` runs a supplied
password through the same predicate (UC-1 §4). Two implementations would eventually
disagree, and the disagreement would be a password the tool wrote and then refused.

`length` is read slightly differently by each, which is deliberate: generation
produces **exactly** `length`, while a *supplied* password satisfies it at
`length` **or longer**. A password an external system dictated is not weaker for
being longer, and refusing it would block the migration case `--from-stdin` exists
for; shorter is a violation.

A policy that no password could satisfy is refused before any drawing happens,
naming what is wrong — a `require:` asking for a class the alphabet lacks, a
`first_char: alpha` against an alphabet with no letters, an alphabet the target's
character set cannot store, or a `length:` that cannot fit the target's byte limit.
§10 catches most of these when the file is read, which is the better moment; the
rest need the target's limits and so cannot be known until a command runs.

---

## 8a. `reports:` — what UC-5's reports check

`sopuli report accounts` reads every account on a target and compares it with
these rules (`../use-cases/uc-05-fleet-reports.md` §4 and §7). The section is
optional, and absent means no rules. A whole config with rules is in
[`examples/reports.yaml`](../../examples/reports.yaml).

```yaml
reports:
  accounts:
    - accounts: [DBSNMP, "ACME_SVC_*"]
      targets: { group: prod }
      settings: { password_lifetime: unlimited }
      oracle: { profile: TECH_NOEXPIRE }
    - accounts: [acme_app_user]
      settings: { password_lifetime: 90 }
    - accounts: [acme_owner]
      login: refused
    - accounts: ["acme_etl_*"]
      postgresql: { valid_until: forbidden }
  oracle:
    profiles:
      - name: TECH_NOEXPIRE
        settings: { password_lifetime: unlimited, failed_login_limit: 10 }
```

| Key | Meaning |
|---|---|
| `accounts[].accounts` | account names, or patterns whose only wildcard is `*`. Names are compared by `upper()`, and on MySQL and MariaDB as `user@host` (below) |
| `accounts[].targets` | the same selector an application entry takes; absent means every target |
| `accounts[].login` | `refused` or `allowed`: whether the accounts must be able to log in |
| `accounts[].settings` | what the accounts' password limits must be |
| `accounts[].oracle.profile` | the database profile the accounts must be on |
| `accounts[].postgresql.valid_until` | `required` or `forbidden`: whether a PostgreSQL role must have a `VALID UNTIL` date in the future, or none. Added in config schema 5.2 (#1459) |
| `oracle.profiles[].name` | a database profile |
| `oracle.profiles[].settings` | what that profile's limits must be, for every account on it |

An `accounts` entry needs at least one of `login:`, `settings:`,
`oracle.profile` and `postgresql.valid_until`, because one with none of them
has nothing to check. An
`oracle.profiles` entry needs `settings:`. A profile name appears once in
`oracle.profiles`.

**`login:` says what the lock must be** (#1447). Every account a rule covers
has its lock checked. Without `login:`, and with `login: allowed`, any lock is
a problem. `login: refused` is for an account nobody should log in as, such as
a schema owner: it passes where nobody can log in with a password, and
otherwise only where somebody set the lock. An open account is a problem. On
Oracle an account made `NO AUTHENTICATION` passes, though its status reads
`OPEN`. A lockout after failed logins does not pass: somebody tried to log in.
On Oracle that is a status with a `LOCKED(TIMED)` component, and the lock ends
by itself after the profile's `PASSWORD_LOCK_TIME`. A status with a `LOCKED`
component passes, such as `LOCKED`, `EXPIRED & LOCKED` or
`LOCKED & IN ROLLOVER`, with one exception. Where the profile's
`PASSWORD_LOCK_TIME` is `UNLIMITED`, Oracle shows a lockout as `LOCKED` too,
and `SYS.USER$` holds the same value as for a lock somebody set (measured on
23.26.3.0.0). There a `LOCKED` account whose failed-login count has reached the
profile's `FAILED_LOGIN_ATTEMPTS` is taken as a lockout, and is a problem. The
count is compared with the limit the profile has now, so a lockout whose limit
was raised afterwards passes, and a lock somebody set after failed logins is a
problem once the limit is lowered to the count (`02-oracle-privileges.md` §2).
The
count needs the optional `READ ON SYS.USER$` grant; without it, such a lock
is *not checked*, never OK. So is a lock whose profile's lock time or limit the
target cannot read. Where the target cannot read the lock, as for a common
account on a PDB target, the check is *not checked*. `login:` is a neutral
word, so it stays outside the product blocks. On PostgreSQL, which has no
lock, `login:` is compared with `NOLOGIN`, and only `login:` judges it:
without the key a `NOLOGIN` role is not a problem, because `NOLOGIN` is also
how a group role is written (UC-5 §4, #1459).
A rule may not give `login: refused` to an account an application declares by
name, because the application logs in as it. A pattern that reaches one is
matched against a database, so the config cannot refuse it: the report does
not apply the pattern's `login:` to an application account, as it does not
apply a rule's profile, and the lock is checked as without the key.

**A key that only one product has goes in that product's block.**
`settings:` holds the words that more than one product has. A rule's
`oracle:` block holds `profile:`, and the section's `oracle:` block holds
`profiles:`, because only Oracle has database profiles. A rule's `postgresql:`
block holds `valid_until:`, because only PostgreSQL has a `VALID UNTIL` date:
`required` wants a date in the future, and `forbidden` wants none, where
`infinity` counts as none. A date in the past is a problem with or without the
key on a role that can log in, and not on a `NOLOGIN` role (UC-5 §4, #1468). On another product the check is *not applicable*. Config schema
5.0 moved the two Oracle keys there from a rule's `profile:` and the section's
`db_profiles:`. A file that still has them in the old place is refused, and the
message names the new place. The tool does not read both places, because the file could then say two
things and nobody could tell which one the run read.

**The settings are not Oracle's words** (UC-5 §7). Each takes `unlimited`, or a
whole number above 0 that the database's value must not exceed:

| Setting | Oracle reads it from | A number means |
|---|---|---|
| `password_lifetime` | the profile's `PASSWORD_LIFE_TIME` | the most days a password may live |
| `failed_login_limit` | the profile's `FAILED_LOGIN_ATTEMPTS` | the most failed logins before the account locks |

`unlimited` matches only an unlimited value, and a number never matches one.
A setting a rule does not name is not compared.

**On MySQL and MariaDB a rule names an account `user@host`**, as an
application does (§*`mysql:` on a target*), because one user name at two hosts
is two accounts. The names are compared as UC-1 compares them: the user
exactly and the host without ASCII case, so `jdoe@%` and `JDOE@%` are two
accounts ([#1461](../decisions/log.md#1461)). `*` stands in the user part
only, as in `acme_*@10.%`. A `*` in the host, or a part in SQL's quotes, is
refused when the file is read, with exit 9. A name without a host reaches no
account on these targets and is never reported missing there: it names the
accounts of the rule's other targets, so a rule written for Oracle may cover
every target. Where every target a rule selects is MySQL or MariaDB, such a
name checks nothing, and the file loads with `SOPULI-W072` for each one
([#1461](../decisions/log.md#1461), part 3).

```yaml
reports:
  accounts:
    - accounts: ["acme_*@10.%", acme_batch@localhost]
      targets: [mysql-prod]
      settings:
        password_lifetime: 90
```

**Kind is never written.** The report says what kind each account is from
where the file declares it: an account in `applications:` is an application
account, one in `personal_accounts:` a personal account, and one that only a
`reports.accounts` rule names a technical account. Any other account on the
target is undeclared.

**An application account's profile comes from its policy.** Its expected
profile is `account.profile` in its policy (§8), so a rule that names an
application account may give it `settings:` and may not give it
`oracle.profile`.
That is refused when the file is read. A pattern that reaches an application
account is matched against a database, so the report applies the policy's
profile there.

**A rule declares nothing for invariant 5.** A name here lets a report check an
account. It does not let any changing command touch it.

---

## 9. Precedence, restated with examples

Order (highest first): **CLI → `SOPULI_*` env → third-party env → profile →
named object → `defaults` → built-in**.

`output` is the setting that shows the most of it at once: it is the one with a
flag, an environment variable *and* a profile layer. Against a config whose `ci`
profile sets `output: json`, climbing one layer per command:

```
$ sopuli config show --explain
  output               = text   [built-in default]

$ sopuli config show --explain --profile ci
"output": { "value": "json", "source": "profile", "source_detail": "profiles.ci.output" }

$ SOPULI_OUTPUT=text sopuli config show --explain --profile ci
  output               = text   [env SOPULI_OUTPUT]

$ SOPULI_OUTPUT=json sopuli config show --explain --profile ci --output text
  output               = text   [cli --output (verb)]
```

The second command answers in JSON because the profile it selected says to, which
is the layer being demonstrated; its line above is abridged from that document's
`invocation.options`. In the last, the flag wins over both the environment and
the profile beneath it — the operator at the keyboard is the more specific intent.

The third-party layer does not appear, because `output` has none: `VAULT_ADDR`
ranking below `SOPULI_VAULT_ADDR` and below `--vault-addr` is §6's to show, being
a setting of a store rather than of the run. A store's keys are nonetheless *in*
this table — as `vaults.<store>.<key>` rows beneath the run's — and
the reason to work `output` rather than `addr` through here is that this section
is about the chain and §6 is about the store.

**These examples are pasted from real runs.** They use `output` because it has a
real layer at every level shown. `vaults.*.addr` has a longer chain, and §6 works
through it.

Safety ratchet — `defaults.safety.readonly: true`, and a `ci` profile that tries
to undo it with `safety: { readonly: false }`:

```
$ sopuli creds apply --application acme --profile ci --output text
sopuli: applying a password is a mutation, and `safety.readonly` is set
  hint: set at defaults.safety.readonly; no layer can relax it (invariant 10) -- `sopuli lock status` reads without writing
```

Exit 8. The profile is the higher layer and loses anyway, and the refusal names
`defaults`, the layer that has to be edited — ties and ratchets resolve toward the
config key, not toward the layer that asked to relax it. `readonly` has no flag, so
there is nothing on the command line to try; `--dry-run` is refused the same way.

Multiple `--config` files layer left to right (deep merge for maps, replace for
lists). The asymmetry is deliberate: a mapping is a set of named settings, so an
overlay that sets `vaults.vault-dev.addr` must not delete `vaults.vault-prod`,
while a list is a whole answer — merging two `accounts:` lists would produce a
whitelist that appears in no file (invariant 5).

**A later file cannot relax a safety setting.** A later file is a
higher-precedence source, so invariant 10 applies between files. Where two files
write a safety setting at the same key, the merged value is the safer one, by the
same rules as between layers: the lowest `max_targets`, the union of
`confirm_environments`, the intersection of `allowed_methods`, and each
boolean's safe value for `readonly`, `locking.break_expired` and `tls.verify`.
The keys are those in a mapping: `defaults`, a profile, a group, a target set or
one of its overrides, and a vault entry. Two things are refused, naming the
file: a later file that replaces a mapping holding an earlier file's safety key
with `null` or anything else that is not a mapping, and a value of the wrong
type in any of the files. A later file whose value loses gets the `SOPULI-W039`
warning, naming both files. A union defeats nobody, so `confirm_environments`
never warns: a later file's environments are added to the earlier file's.

```yaml
# floor.yaml
defaults:
  safety: { readonly: true, max_targets: 5 }
```

```yaml
# local.yaml
defaults:
  safety: { readonly: false, max_targets: 500 }
```

```
$ sopuli --config sopuli.yaml --config floor.yaml --config local.yaml config validate
config: sopuli.yaml
        floor.yaml (layered)
        local.yaml (layered)

ok: 1 target, 2 bindings, 2 warnings

2 warnings:
  local.yaml asked for false; defaults.safety.readonly stays true (floor.yaml) -- safety settings only ratchet toward safe
    hint: invariant 10: a safety setting cannot be relaxed by a later --config file
  local.yaml asked for 500; defaults.safety.max_targets stays 5 (floor.yaml) -- safety settings only ratchet toward safe
    hint: invariant 10: a safety setting cannot be relaxed by a later --config file
```

A `targets:` list is still replaced whole, safety blocks included, because a list
is a whole answer. A floor that a layered file must not lower belongs in
`defaults.safety`, which applies to every target. A group's block holds between
files too, but a later file can change which targets the group matches, through
its `match:` or the targets' labels. Reasons: [#855](../decisions/log.md#855).

Each layer is a config file in its own right, `version:` included, and is checked
on its own — permissions, encoding, parse, version — before anything is merged.
So a file-level error still names its file. A *validation* error over several
layers carries its key path but no filename: the value may have been written in
one file and overridden in another, and naming either would be a guess.

A `safety:` block may appear under `defaults`, a target, a group, or a
profile, and unlike everything else these do **not** follow last-one-wins: the
resolved value is the *safest* of all layers — lowest `max_targets`, union of
`confirm_environments`, `readonly: true` if any layer sets it.

**A target's and a group's are merged later than the rest.** They are
layer 4 and they go through this same resolver, but they cannot be resolved at
the boundary with the others: which of them applies depends on which targets the
run is about to reach, and no selector has run yet. So a verb merges them once it
has narrowed its estate and before it builds its plan. §3a says which blocks
speak and what `readonly` does when one fires; the merge itself is the ordinary
one, and the reported location is the lowest-authority contributor as it is
everywhere else.

### The unit that gets resolved is a setting, not an option

`readonly` has no flag at all. `output` can come from a profile block.
`--dry-run` has both a flag and `SOPULI_DRY_RUN`. A resolver keyed on
command-line options would leave half the things that need a merge policy with
nowhere to declare one.

So the resolvable unit is a **setting** — `safety.dry_run`, `output`,
`safety.readonly` — declared with its type, the layers that may supply it, and
how colliding layers merge. Flags, `SOPULI_*` variables and config keys all bind
to setting names. The same declarations are what `invocation.options` and
`config show --resolved --explain` iterate over, so the merge rule, the JSON
attribution and the human view are one mechanism rather than three that must
agree. Implemented in `sopuli/settings/`.

A setting's declared layers are **enforced**: a value arriving from a layer the
setting does not list is a programming error, not a silently-accepted override.
Otherwise the table above describes intent rather than behaviour.

### Two merge policies

| Policy | Rule | Applies to |
|---|---|---|
| `override` | the highest-authority layer wins | everything not below |
| `ratchet` | the *safest* layer wins, whichever it is | every setting in `SAFETY_SETTINGS`, such as `safety.readonly`, `locking.break_expired` and `vaults.*.tls.verify`. §3a's `tls:` says why certificate verification is a safety setting |

The ratcheted set is invariant 10's, and it is one frozenset, `SAFETY_SETTINGS`, in
`sopuli/settings/registry.py` so it can be reviewed at a glance. A setting
declaring `ratchet` without being in it — or the reverse — fails to construct,
so the two cannot drift apart.

Merge policy is a **required** field with no default. The failure mode worth
designing against is not a wrong policy; it is a safety setting added later that
silently inherits `override` because nobody wrote one.

One policy, **four** shapes. Three are taken from the setting's type — a boolean
ratchets toward its safe value, an integer to the minimum, a list to the union —
and the fourth is declared, because the type could not give it.

**The declared one is `safety.delivery.allowed_methods`, which ratchets by
intersection** ([H6](../decisions/log.md#h6)). It restricts which UC-2 delivery methods an estate may
use, and each layer may only narrow the set: a higher-authority layer cannot
restore a method a lower one removed, which is what makes it a ratchet rather than
a list somebody can edit upward. It cannot be read off the type because
`confirm_environments` is a list of strings as well, and the two must merge
oppositely — so the shape is a field on the setting, exactly as `safe_bool`
already is for the booleans whose polarity the type could not give either. That
precedent is the reason this is a fourth shape rather than a second mechanism.

**Why not a `forbidden_methods` union**, which would have needed no new code at
all: it is fail-open on upgrade. A union names what is refused, so a delivery
method added in a later release is permitted by every estate that has not yet
heard of it. An intersection names what is permitted, so the same method is
unusable until somebody writes it down. `00-principles.md` P3 carries that
argument; what belongs here are the three rules the intersection needs and the
union does not:

- **Unset means no constraint, not the empty intersection.** §9's rule that a
  layer which said nothing drops out already covers it, and for a union it falls
  out for free — but here getting it wrong turns a file that configures nothing
  into an estate that can deliver nothing, so it is stated rather than inherited.
- **Two layers with disjoint lists are a plan-time refusal** (invariant 4) naming
  both layers. A union has no such case; an empty intersection is a configuration
  nobody can have meant, and guessing which layer to honour would be choosing
  which guard to ignore.
- **There is no `forbidden_methods`, now or later.** One key, so there is no
  evaluation order to document and no second spelling of one guard. Adding the
  second key is a decision rather than an addition.

**Which boolean value is the safe one is declared per setting.** `readonly: true`
refuses more, so one layer asking for it is enough. `break_expired: true`
refuses *less* — it is permission rather than a guard — so there the layer saying
`false` is the one that must win, and one layer withholding permission is enough.
Merging both with "true wins" would have advertised a guardrail while doing the
opposite of one. The direction is a field on the setting rather than something
inferred from its name, because a ratchet that reads its polarity out of a string
flips silently the day somebody renames a setting. `relax-but-bounded` was
considered for `--force` and deliberately not built, and P3's answer is why
it is not needed: `--force` overrides the *account* guardrails of
`02-oracle-privileges.md` §4, never a safety setting, so it is not a setting at
all. That is invariant 10 made structural — a flag with no entry in the registry
has no layer to arrive on and nothing to relax. Because the field is required and
declared, adding a third policy later is additive rather than a migration.

Two rules follow from the ratchet and are easy to get backwards:

- **The built-in default is a fallback, not a contributor.** If any other layer
  spoke, layer 6 drops out before merging. A built-in that took part in a ratchet
  would be an unremovable floor rather than a default: a built-in `confirm: true`
  would make `profiles.ci.confirm: false` unreachable forever. "Built-in default"
  in `--explain` means precisely *nothing else spoke*.
- **Ties resolve downward.** Where several layers supply the effective value —
  two of them saying `readonly: true`, or three contributing to a union — the
  reported source is the *lowest-authority* one. If config says `readonly: true`
  and a flag asked to relax it, the answer to "why did this refuse to write" is
  the config key. It is also the only actionable answer: dropping the flag
  changes nothing, editing the key does.

---

## 9a. The file itself

Before any key is looked at, the file has to be one the tool will read at all.
Implemented in `sopuli/config/loading.py`; decided in
[ADR-004](../decisions/adr-004-yaml-parser.md).

| Rule | Why |
|---|---|
| `version:` is required, and must be a number this build knows | A file with no version cannot be migrated later — nothing distinguishes "written before versioning" from "written for a version we do not have" |
| The root must be a mapping | A list or a bare scalar is a different file, not an empty config |
| UTF-8, with or without a BOM | Notepad writes a BOM and offers no way not to, and Windows is a supported tier |
| Parsed with `safe_load` only | A config file may arrive from a shared drive; the default loader would construct Python objects from tags in it |
| **Duplicate keys are an error** | Stock YAML keeps the last one silently. Invariant 5 makes this file the whitelist, and a whitelist that can lose half its entries without saying so is not one |
| **`yes` / `no` / `on` / `off` stay strings** | PyYAML is YAML 1.1, where they are booleans. Tenants, environments and PDB suffixes are bare words here, and each flows into a rendered secret path — a tenant called `no` becoming `False` would surface only as a wrong path |

Anchors and merge keys (`<<:`) work normally; a merged-in key does not count as
a duplicate.

Errors name a location. Parse errors carry a line and column; validation errors
carry a key path (`applications[1].secret_template`). "invalid config" is not an
error message for a file this long.

---

## 9b. The published schema

P3 requires a published JSON Schema. It is
[`docs/schemas/sopuli-config-5.11.schema.json`](../schemas/sopuli-config-5.11.schema.json),
Draft 2020-12, and it exists for the editor rather than for the tool: pointed at
from a YAML language server, it gives completion and inline errors while somebody
is editing a 130-line file, which is worth more than the validation itself.

**It is generated, not maintained.** `sopuli/config/schema.py` composes it from
the same constants the builders validate with — `TARGET_KEYS`, `VAULT_TYPES`,
`CHARSETS`, `SUPPORTED_VERSIONS` and the rest — and refuses to generate at all if
a section's keys and its type table disagree. Regenerate with:

```
python -m sopuli.config.schema > docs/schemas/sopuli-config-5.11.schema.json
```

`tests/config/test_schema.py` fails when the committed file is not what the model
produces today, so a key cannot be added to a section without the schema moving
with it. Two hand-written descriptions of one schema drift, and the one that
drifts silently is the published one, because nothing runs it.

The version in the filename is the schema contract's, not the config file's. A
new optional key is a minor bump and changes nothing about a file that says
`version: 1`. Removing a key, or a value of a closed set, is a major bump,
because a file that used it no longer validates.

**A removed key does not change `version:`.** The file's `version:` marks a
format that needs migrating, and a file without the key needs no migration.
The tool refuses a removed key by name and says why it was removed, so the
refusal does not read as a typo. The changelog lists the removal as a breaking
change. A key that moved is a major bump too, and `version:` stays: the tool
refuses the old place by name and says where the key went, and the operator
moves it by hand.

**What it says.** Key names, JSON types, the closed sets, which keys are
required, and `additionalProperties: false` — P3's "exits non-zero on unknown
keys", in the form an editor can use. The shape rules of §4 are here too, since
they are about shape: one outer dimension, one list per value. So is a
MaterialRef's — exactly one of `env` / `file` / `keyring`, and no property for a value at all,
which is the one rule in the artefact that is a security property rather than a
convenience (P2).

**What it deliberately does not say.** Every rule in §10 that relates two keys
to each other stays with the hand-written validators, because those errors have
to name the offending key and a `oneOf` failure reports every branch that did not
match instead:

| Rule | §10 |
|---|---|
| the inline form and `applications:` are mutually exclusive | yes |
| `secret` and `secret_template` are mutually exclusive | §3 |
| an `auth:` block carries only the keys its own `method:` takes | §3a |
| `admin.auth: external` requires a TNS-alias `dsn` and no `username` | yes |
| `run_as.auth: external` has the same rules, and `run_as:` needs a `username` under every other method | yes |
| `oracle:` only on an Oracle target, `postgres:` only on a PostgreSQL target, `mysql:` only on a MySQL target, `mariadb:` only on a MariaDB target, and `mssql:` only on a SQL Server target | yes |
| a PostgreSQL, MySQL, MariaDB or SQL Server target has a `host:port` `dsn` and no `admin.auth: external` | yes |
| `postgres.sslrootcert` only with `sslmode: verify-ca` or `verify-full` | yes |
| `mysql.ssl_ca` and `mariadb.ssl_ca` only with `ssl_mode: VERIFY_CA` or `VERIFY_IDENTITY` | yes |
| `mssql.trust_server_certificate` and `mssql.host_name_in_certificate` only with `encrypt: mandatory`, `mssql.server_certificate` only with `encrypt: strict`, and `host_name_in_certificate` not beside `trust_server_certificate: true` | yes |
| an application's `oracle: container_clause` may not bind to a target of another product, and neither may `oracle.default_tablespace`, `oracle.temporary_tablespace` or `oracle.quota` of an application or a personal-accounts entry | yes |
| `roles_exact: true` needs a non-empty `roles`, and a role is not written twice | yes |
| `roles` and `roles_exact` may not bind to a target of another product than Oracle, and an override's `roles` is never empty | yes |
| a tablespace name in `oracle.quota` is not empty | yes |
| a `personal_accounts:` entry with `roles_exact: true` and a `role:` predicate lists that role in `roles` (by `upper()`) | yes |
| a `profile:` predicate entry that is a `user apply` entry (non-empty `roles` or any Oracle creation attribute) has a policy (`policy:`, else `defaults.policy`) that sets no `account.profile`, or the same one (by `upper()`) | yes |
| a tablespace is not named twice in one `oracle.quota`, by `upper()` | yes |
| two accounts may not resolve to one secret ref | yes |
| `require:` may not exceed `length:`, or ask for specials a charset lacks | yes |
| `allow:` belongs to `charset: custom` | §8 |
| `length:` is at least 12, and the alphabet has at least 10 distinct characters | §8 |
| every `vault`, `policy`, `group`, `profile` and target name must resolve | yes |
| a `for_each`'s inner dimension must be one variable throughout | §4 |
| a profile may not set a key that changes scope | §5 |
| `locking.break_expired` beside an `advisory-only` store | yes |
| an `oci` store requires `vault_id`, `compartment_id` and `key_id`, and refuses HashiCorp's keys and auth methods | §3a |
| a `file` store requires `identity` and an `addr`, refuses HashiCorp's other keys, `timeout_s`, `tls:` and `auth:`, and takes no `recipients` that is not an `age1…` recipient | §3a |
| an application's ref must have somewhere to stage into, on a `hashicorp`, `file` or `oci` store | §7 |
| a ref on an `oci` store is one OCI secret name | §7 |
| `reset_records:` and a delivery method's `vault:` may not name an `oci` or `file` store | UC-2 §3.1 |
| the selected `delivery.method` must have a sub-block of the same name | §6 of UC-2 |

So a file the schema accepts may still be refused by `sopuli config validate`,
and that is the intended division rather than a gap. The schema is the fast,
local, incomplete check; the tool is the complete one.

**Incomplete, never looser** — the division only works in one direction. A file
the *tool* accepts and the schema refuses inverts it: the editor reports an error
on a file that runs, which teaches people to stop trusting the editor. The case
to watch is a key written with nothing under it. YAML reads
`safety:` with an empty body as `null`, and the builders read that null as *the
key is absent* — while the schema types the property as an object and refuses it.
So **key presence decides, never the value**: a builder asks whether the key was
written and hands anything present to the field helper, which names the key when
it refuses.

Reading the null as absence is also the dangerous direction for guards:
`confirm_environments: null` would silently mean "confirm nothing, anywhere", and
`safety: null` would silently be a layer with no guard on it at all. A file that says either is a file whose author thinks it says
something else.

### Pointing an editor at it

A schema nothing is pointed at is a file in a directory. The association is made
from the config file itself, with a comment on the first line:

```yaml
# yaml-language-server: $schema=./sopuli-config-5.11.schema.json
version: 1
```

That comment is the [YAML Language Server][yamlls] convention, which is what the
Red Hat **YAML** extension for VS Code uses, and what most other editors' YAML
support is built on. Verified with that extension: hovering a key shows the
description the generator wrote for it, and an unknown key is underlined where it
was typed.

**The path is relative to the YAML file**, not to the repository. Copy the schema
next to the config, or point at it where it lives — `$schema=../sopuli-dba/docs/schemas/sopuli-config-5.11.schema.json`
is as valid as the form above.

**The `$id` inside the schema is an identifier, not an address.** It reads like a
URL because JSON Schema identifiers conventionally do, and it matches the sibling
schemas — but nothing serves it, so it is not a value to paste after `$schema=`.
Use a path to a local copy.

**Every complete example in this documentation carries the comment.** Not
decoration: the line is the only part of using the schema that has to be
discovered rather than deduced, and a reader who copies a worked example as a
starting file should get the editor support without having read this section.
Fragments — an `applications:` block on its own, a `groups:` snippet — do not,
because they are not files. `tests/config/test_design_document_examples.py`
enforces the split, so an example added later cannot quietly drop the line, and a
schema version bump has to be reflected in the examples that name it.

[yamlls]: https://github.com/redhat-developer/yaml-language-server

### `sopuli config validate`

The command P3 names. It loads the file through the same path every other command
does — discovery, the permission check, the hardened parser, the builders — and
reports what it found:

| Outcome | Exit | Output |
|---|---|---|
| the file loads | 0 | the files read, and how much they declare: targets, bindings, warnings |
| §10 warnings | 0 | each warning in full, and `diagnostics[]` under `--output json` |
| a declared backend this machine cannot serve | 0 | a warning naming the store and its `type` (`SOPULI-W003`), and either the extra that supplies it or that there is nothing to install |
| anything §9a or §10 refuses | 9 | the message, with its key path and its hint |

**A missing backend warns rather than fails (ADR-006, E4).** The config is
valid; the install is incomplete, and those are different sentences. Validating
on a laptop a file that runs on a scheduler elsewhere is the ordinary case, not
the strange one, and a validator that calls a good file broken is less
trustworthy for exactly the case it exists to serve. The command that actually
needs the client is where this becomes an error (§3a).

**Missing means "this machine cannot serve it", not "the client is absent"**
(E4). A type whose client is not installed warns, and so would a type with no
backend module in this build; every type §3a accepts has one today. The
wording says which case it is. On a base install:

```console
$ sopuli --config validate.yaml config validate
config: validate.yaml

ok: 0 targets, 0 bindings, 2 warnings

2 warnings:
  vault "vault-local" declares type "file", but that backend is not installed; install it with: pip install "sopuli-dba[file]", or after a pipx install: pipx runpip sopuli-dba install "sopuli-dba[file]"
  vault "vault-hc" declares type "hashicorp", but that backend is not installed; install it with: pip install "sopuli-dba[hashicorp]", or after a pipx install: pipx runpip sopuli-dba install "sopuli-dba[hashicorp]"
```

Ordered by backend `type:` rather than by the order the stores are written in —
the survey's order, so a reader comparing this against `doctor`'s table is
reading the same list twice rather than two shuffles of it.

A type with no module would be a warning `pip` cannot act on. The action it
names would still be real: *do not deploy this file yet*.

**The same survey `doctor` reads, at a different level.** One function answers
"can this machine serve it" for the whole tool (`sopuli/diagnostics.py`'s
`install_diagnostics`); `doctor` reads it as an `error` and exits 9 (E6), this
command reads it as a `warning` and exits 0. What differs is each command's
judgement of what the fact is worth, never the fact. `doctor` additionally
*reports* the survey as a table, which is E6's and its alone — this command
answers "is my file good", and a row per registry entry would bury the answer.

Exit 9 rather than 1 or 2: a scheduler can tell "fix your file" from "something
broke" *and* from "fix your command line". A bad file produces a run document
under `--output json` — the invocation resolved and it is the configuration that
failed, which is J7's seam (`03-json-output.md` §6). This command is the reason
the seam is there: reporting configuration problems is its entire purpose, and a
validator that goes silent exactly when it has something to say is not one.

It validates through the builders, not through the published schema above. The
two are not equivalent and the stricter one wins; `jsonschema` stays a
development dependency.

Offline, like `config show`: no vault and no database is contacted.

Secret refs are typed as strings. §7's grammar is parsed by
`sopuli/config/secret_refs.py`, and a regex approximation of it in a published
artefact would be a second parser that disagrees with the first in a way nobody
notices until a rotation.

---

## 9c. Composing a first config (`config compose`)

`sopuli config compose PATH` writes a first config from a DBA's answers
(#1863). It is for a first file: one product, a few targets, one or two
applications. The file then grows by hand, from its comments and `examples/`.
`docs/local-testing.md` §5 shows a run.

**What it asks**, in this order:

1. The product, once. Every target in the file is that product.
2. Each target: name, `environment`, `dsn`, and the `admin:` login, as a user
   name and a source: `env`, `prompt`, `keyring`, or on Oracle `external`. For
   `env` it asks for the variable, `SOPULI_DB_ADMIN_PASSWORD` unless the DBA
   names another, so targets whose admins have different passwords can be
   reached in one run. A `sql run` login may not reuse an admin's variable. On
   Oracle it also asks for the `oracle:` scope and container, which are
   assertions (§3a), so it asks for them and never reads them from the server.
   On PostgreSQL, MySQL, MariaDB and SQL Server it asks how the tool reaches
   the server (#1870), below.
3. Whether to manage application passwords, and whether to set up `sql run`.
   Looking around with `doctor` and the `report` commands needs nothing more.
4. For application passwords, the store: a HashiCorp Vault with a KV version 2
   mount and `token` or `oidc` login, an OCI Vault, or, with no vault, a local
   `file` store.
5. Each application, at most two: its name and accounts, then the secret
   template, which it proposes and shows expanded for the DBA's own targets.
6. For `sql run`, the `run_as:` login under `defaults:`.

**What it writes.** One owner-only file at PATH, with a comment on each section
that names the section of this document that explains it, and a closing list of
what it did not set up: personal accounts, `user apply`, target sets and safety
settings. Every value the DBA typed is written as a double-quoted scalar, so no
answer can become YAML syntax. The policy is `standard`: length 24,
`alnum_safe`, `first_char: alpha`, one of each class. The proposed template has
no `{target}`, so the targets of one environment share one password, and the
preview names the targets that share one:

| Store | Oracle, PostgreSQL, SQL Server | MySQL, MariaDB |
|---|---|---|
| HashiCorp, `file` | `<store>:<app>/{env}/db#passwords/{account}` | `<store>:<app>/{env}/{host}#passwords/{user}` |
| OCI | `<store>:<app>-{env}-db#passwords/{account}` | `<store>:<app>-{env}-{host}#passwords/{user}` |

An application's accounts share one document, each under a pointer of its own,
`passwords/{account}`: a bare `#{account}` would put every account's `pending`
at the document root, which the stage collision rule (§7) refuses. An OCI
secret is one name with no `/` (§7), so the parts of its name are joined with
`-` there. On MySQL and MariaDB `{host}` keeps one user's accounts at different
hosts apart.

**How it checks.** Each answer is checked as it is given, by this loader's
validation of everything answered so far, and an answer the loader refuses is
asked again with the loader's message. On PostgreSQL, MySQL, MariaDB and SQL
Server the loader refuses a DSN that can carry a password, and on Oracle a DSN
with a login in front, by the rules in §10. Compose asks for the Oracle DSN
again at once, before the login questions. Neither message repeats the DSN.
An application name or a store name that the proposed template cannot hold,
such as one with `#`, is asked again at the name. The finished file is
validated once more before it is written.

**What it refuses or never writes.**

- PATH that exists: the command never overwrites a file. A PATH whose folder
  does not exist. Both exit 2 before the first question; under `--dry-run`,
  which writes nothing, neither is checked. A PATH that appears while the
  questions are asked exits 2 too, and a write that fails partway, such as on
  a full disk, removes what it wrote, so the next run is not refused.
- A typed answer with a control character, a Unicode line break (U+0085,
  U+2028, U+2029) or a format character, such as a bidi override or a
  zero-width space: it is asked again, with the character named. YAML reads
  those breaks as line ends, so one would end a comment early, and a format
  character makes the file show something other than what the loader reads.
- A secret value. No question asks for one (invariant 1).
- KV version 1. It has no compare-and-set, so a changing command would need
  `locking: advisory-only`, and compose never writes a weakened safety setting.
- A `file` store beside a `prod` target. The store is written with
  `non_production: true` (§10), so the loader would refuse the pair. With a
  `prod` target and no vault, the file has no applications.
- The age identity. For a `file` store compose prints the steps that make it,
  and names its path in the file. Making it would write a secret key, which no
  part of the tool does (invariant 2).
- A connection. Compose opens no socket. At the end it offers to run `doctor`
  with the new file, in a process of its own, and exits with `doctor`'s exit
  code if accepted.
- A weak TLS mode on a `prod` target. The TLS question offers a `prod` target
  only the answers that verify the server.

**TLS** ([#1870](../decisions/log.md#1870)). For each PostgreSQL, MySQL,
MariaDB or SQL Server target compose asks how the tool reaches the server, and
writes the product's own keys:

| Answer | PostgreSQL | MySQL, MariaDB | SQL Server |
|---|---|---|---|
| `verify`, the default | nothing | nothing | nothing |
| `verify-with-ca-file` | `sslrootcert` | `ssl_ca` | not offered |
| `encrypt-only` | `sslmode: require` | `ssl_mode: REQUIRED` | `trust_server_certificate: true` |
| `none` | `sslmode: disable` | `ssl_mode: DISABLED` | `encrypt: optional` |

A `prod` target is offered only `verify` and `verify-with-ca-file`. SQL Server
has no CA file key, because its client checks the operating system's trust
store, so a SQL Server `prod` target is not asked: compose says to add a
private CA to that store instead. A CA file must be an absolute path, because
libpq and PyMySQL read it as written and do not expand `~`. Above
`encrypt-only` or `none` compose writes a comment that says what the mode gives
up, as it does above a `file` store's `locking: advisory-only`: the server is
not verified, or the connection is not encrypted, what crosses it then, that
`safety: { require_encryption: true }` would refuse the target, and that each
run warns with `SOPULI-W058`. Compose does not write `require_encryption`.

**It is not a run.** It asks questions, so it has no `--output json` form and
emits no run document, like `about` (`03-json-output.md`). It reads no config
and refuses the global options written before it, except `--color`. Its
`--dry-run` is its own option: it prints the file and writes nothing. The
safety ratchet on `dry_run` from the environment or a profile does not reach
it, because that guards changes to accounts and stores, and compose makes
neither.

---

## 10. Validation rules worth enforcing early

- unknown keys → error, not warning
- a label key in a group `match:`, a `targets: { match: … }` or an override
  `where:` that no target in the expanded estate carries → error, naming the
  key and listing the keys the targets do carry (§2). A value that matches no
  target is allowed
- bindings that resolve to one password (the same field and pointer in the same
  document) under different policies → error, naming the account, the ref and
  each policy with a target it governs (§7)
- both top-level `accounts:` and `applications:` present → error
- a secret ref that cannot produce **distinct refs for distinct accounts** → error.
  Concretely: more than one account declared, and none of `{account}`,
  `{account_lower}`, `{account_upper}`, `{user}` and `{host}` appears in
  `secret` / `secret_template`. `{user}` or `{host}` alone can still render two
  MySQL accounts alike, as `{user}` does `acme_app@10.%` and `acme_app@%`, and
  `{host}` does `10.%` and a host named `10.any`; the next rule refuses such a
  pair.
  The second password written would overwrite the first, and whichever
  application reads the first is locked out at the next rotation. This is about
  *accounts*, not scopes — one account sharing a password across eleven PDBs is
  legal and often intended (§7), and is surfaced in plan output rather than
  refused
- two accounts whose refs resolve to the same place in the same document, or to
  places where one contains the other (`#DB` and `#DB/{account}`, or a ref with
  no field beside one with a field) → error, naming both accounts and where they
  are declared. It is the rule above, for refs that two entries write. It
  applies to every store, a store that stages natively included. Where one
  store comes only from a profile or `SOPULI_VAULT`, the file cannot show the
  pair: a run that draws both accounts refuses the write, and a run whose
  selectors leave one out does not see it ([#841](../decisions/log.md#841))
- in `reports:` (§8a): a `reports.accounts` rule with none of `login:`,
  `settings:`, `oracle.profile` and `postgresql.valid_until`, a `login:` other than `refused` or
  `allowed`, an empty `settings:`, `oracle:` or `postgresql:`, a setting that is neither
  `unlimited` nor a whole number above 0, a pattern using a wildcard other than
  `*`, an account named twice (in one rule or across rules), an `oracle.profile`
  or `login: refused` given by name to an account an application declares, a
  `reports.oracle.profiles` name
  written twice, and a rule's `targets:` naming a group, target or label key the
  file does not have → error
- a key that moved → error, naming the key and its new place (§8a). A
  `reports.accounts` rule's `profile:` moved to `oracle.profile`, and
  `reports.db_profiles` to `reports.oracle.profiles`, in config schema 5.0
- a `personal_accounts:` entry naming none of `accounts:`, `profile:` and `role:`,
  or more than one of them → error. None declares nothing, which invariant 5 says
  is the default anyway and is not worth an entry; two would mean either the union
  or the intersection, and picking one silently is how a whitelist stops being
  readable. Two entries are the union, written down
- a name declared **both** as an application account and a personal one → error
  naming both sections ([H1](../decisions/log.md#h1)). The two carry different guarantees — mastered
  by a secret, or handed to a person — so a name in both is ambiguous about which
  applies, and the tool refuses rather than choosing. Compared by
  `upper()`, because `sopuli/config/selection.py` compares that way and one
  `--account` would otherwise reach two "distinct" spellings. **Only the
  enumerated form is checkable here**: an account a predicate admits and an
  application declares collides where no file can see it, and the verb that
  resolves the predicate is where that is caught
- a duplicate account name inside `personal_accounts:` → error, on the same
  comparison and for the same reason
- a duplicate account name inside one application's `accounts:` → error,
  compared with `upper()`, which is how the driver looks a user up. Oracle reads
  an unquoted `acme_web_user` and `ACME_WEB_USER` as one user, and `{account}`
  renders each spelling as written, so two spellings would be one user with two
  secret paths, rotated twice in one run
- one database user on one target bound to two different places by two
  application entries → error, naming both entries, the user, the target and
  both refs. Names are compared with `upper()`, as above, and targets after
  expansion. The database holds one password for the user, so two documents
  would give two passwords, one run would rotate the user twice, and the
  document applied second would lock the other application out. No verb
  writes one password to two stores, so a mirror in a second store is refused
  too; mirror writes are C6, deferred (§11). An entry with no ref still
  declares the user, so beside one with a ref it is refused as well. Two
  entries that bind the user to one place, spelled the same way, hold
  one password and load. Two spellings are refused even at one place, because
  every later step keys on the name as written. A store that comes only from a
  profile or `SOPULI_VAULT` counts as a different store from one an entry
  names: the run may choose another, and nothing after the load compares the
  two. Name the store in both entries
  ([#874](../decisions/log.md#874))
- an `overrides` entry patching `accounts` → error. Invariant 5 says selectors
  filter the declared set and cannot extend it, not even under `--force`. A
  patchable `accounts` would be a label match buried in a long file that adds to
  the whitelist; what the tool manages has to be readable from `accounts:` alone
- an `accounts:` item that is a mapping, such as `{ name: x, policy: y }` →
  error. An application entry has no per-account settings; an account that needs
  them goes in an entry of its own (§2, C4)
- an `account` or `accounts` key in `overrides[].where` → error, whatever the
  targets' labels are. `where:` matches a whole target, so it cannot single out
  an account (§2, C4)
- two `targets:` entries with the same `name` → error. `--target` becomes
  ambiguous, and the second would shadow the first everywhere a name is looked up
- a `for_each` with more or fewer than one outer dimension, or with two list
  variables in one value → error (§4 rules 1 and 6), rather than a set that
  generates a surprising number of targets
- a target with `environment: prod` whose own `vault:` names a vault marked
  `non_production: true` → error, whatever store its passwords use
- a password of a target with `environment: prod` kept in, read from or
  delivered into a vault marked `non_production: true` → error (#1435). This
  covers an application binding's store, wherever it was named (an
  application entry's or an override's `vault:`, a ref's prefix, or
  `defaults.vault`), the store an `admin.auth.secret` is read from, and the
  store an unseen UC-2 delivery writes into. The error points at the key that
  chose the store. A store that a profile's `vault:` or `SOPULI_VAULT`
  supplies is checked when the run resolves it, before the store is opened,
  and the hint names which of the two chose it. `reset_records:` is not
  checked: the journal holds no password
- `locking.break_expired: true` anywhere in the file while any vault is
  `locking: advisory-only` → error naming both ends. Either alone is
  legitimate; together they are an unattended run taking over a lock with no
  fence to stop the run it took it from, which is how two runners end up applying
  different passwords to different targets. Both halves are written in the file,
  so the answer does not depend on which targets a run selects
- auth material written inline — a string where a MaterialRef belongs → error, and
  a different one from "wrong type": it is the credential itself appearing in a
  file that is committed and shared, which P2 forbids outright
- a MaterialRef naming two sources, or none → error. Two leave nothing to say which
  was meant, so the tool would silently pick one and authenticate as something
  nobody chose
- an `auth:` key that belongs to another method → error, naming the method in
  force. `role_id` under `method: token` is a leftover from an edit that changed
  the method, not a typo
- a method written as a bare value when it needs material — `auth: approle` →
  error. There is nowhere in a scalar to say where `role_id` comes from, and the
  alternative is a fall-through into some other method that nobody can explain
  afterwards
- an `auth:` method missing material it requires → error at load, not at the first
  rotation (invariant 4). `admin.auth: vault` with no `secret:` is the same rule:
  there is no default admin path, and guessing at one is how a run authenticates as
  something nobody chose
- `admin.auth: external` on a target of any product but Oracle → error, because
  external authentication is an Oracle wallet
- `admin.auth: external` on an Oracle target whose `dsn` is not a TNS alias →
  error. External auth connects as `/@alias` and the wallet is keyed on that
  alias, so an EZConnect string fails as an *authentication* error, which is the
  most misleading way for a config mistake to surface
- an `oracle:`, `postgres:`, `mysql:`, `mariadb:` or `mssql:` block on a target of another product →
  error naming the target. It would load and do nothing. Checked after
  expansion, because an override can change a generated target's `type`
- a PostgreSQL, MySQL, MariaDB or SQL Server `dsn` that is not `host:port` → error. A connection URI
  or a keyword string can carry a password, and the message does not repeat the
  value
- an Oracle `dsn` with an `@`, unless it is a connect descriptor → error
  (#1865). python-oracledb reads `user/password@` and `user@` in front of every
  form, and no form needs an `@` of its own. The driver splits on the last
  `@`, and a password may hold a `?`, so an `@` in an Easy Connect Plus
  parameter, such as a `wallet_location` path, cannot be told from a login: put
  such a path in a descriptor or a TNS alias. Inside a descriptor an `@` is part
  of a value, because nothing can stand in front of the `(`. The tool passes
  the user apart from the dsn, so it does not log in with a password written
  there, and deleting the login changes no connection. The message does not
  repeat the value
- `postgres.sslrootcert` with an `sslmode` other than `verify-ca` or
  `verify-full` → error. libpq ignores the file below `require`, and under
  `require` it turns the mode into `verify-ca` without saying so
- `mysql.ssl_ca` or `mariadb.ssl_ca` with an `ssl_mode` other than
  `VERIFY_CA` or `VERIFY_IDENTITY` → error, because no other mode checks the
  server against the file
- `mssql.trust_server_certificate` or `mssql.host_name_in_certificate` under
  an `encrypt` other than `mandatory`, or `mssql.server_certificate` under one
  other than `strict` → error, because the key does nothing there; and
  `host_name_in_certificate` beside `trust_server_certificate: true` → error,
  because a trusted certificate's name is not checked
- an application's or an override's `oracle: container_clause` on an
  application that binds to a target of any product but Oracle → error. A role
  or an account there belongs to the whole cluster, server or instance, so
  there is no container
- an application's or a `personal_accounts:` entry's `oracle: default_tablespace`,
  `temporary_tablespace` or `quota` on an entry that binds to a target of any
  product but Oracle → error, for the same reason: the key would load and do
  nothing
- `roles` or `roles_exact` on an application entry that binds a target of any
  product but Oracle and PostgreSQL, or on a `personal_accounts:` entry that
  binds a target of any product but Oracle → error, since `user apply` is built
  for that entry nowhere else. An override with
  `roles: []` → error, since `roles_exact` would revoke every role. A null or
  empty tablespace name in `oracle.quota` → error
- `roles_exact: true` with no `roles:`, or an empty list → error, since it would
  revoke every role; and a role written twice in one list → error
- a `personal_accounts:` entry with `roles_exact: true` and a `role:` predicate
  whose role is not in `roles` → error, since it would revoke the role that
  declares the entry. An empty `roles` is refused first, by the rule above
- a `personal_accounts:` entry declared by `profile:` that is a `user apply`
  entry, whose policy (its `policy:`, else `defaults.policy`) has an
  `account.profile` other than that profile → error, since `user apply` would
  move the accounts off the profile that admits them. A `user apply` entry is an
  entry that declares non-empty `roles` or any Oracle creation attribute
  (`default_tablespace`, `temporary_tablespace`, `quota`); an entry with neither
  is not checked. Names compare by `upper()`
- a tablespace named twice in one `oracle.quota`, compared by `upper()` → error
- `admin.auth: external` beside a `username:` → error rather than the username
  being ignored. The wallet decides who connects, and a file that appears to name
  the connecting account while the wallet names another is worth stopping for
- a malformed `admin.auth.secret` → error (§7), like any other ref, wherever it is
  written; and one still holding a `{placeholder}` on an explicit target → error,
  since a target set's dimensions are the only thing that renders one
- a declared `oracle.scope` or `oracle.container` that disagrees with what the
  driver finds on connect → error naming both. Not a load-time rule — it is the one
  check here that needs a session, and it is what catches a `dsn:` edit that
  repointed a target at a different container
- a `target_set` whose `name` renders a duplicate → error, listing the collision.
  Across the whole estate, not one set: a generated name colliding with an
  explicit `targets:` entry makes `--target` just as ambiguous
- an `overrides` key naming a target the set does not generate → error (catches
  renames)
- an unresolved `{placeholder}` anywhere → error, never an empty string. So is an
  unbalanced or empty one, because there is no escape syntax to have meant
- a `secret` / `secret_template` that is not a well-formed ref → error (§7),
  wherever it is written, including inside an `overrides` entry
- a `for_each` variable named after the dimension it sits under → error (§4);
  `{env}` with two meanings resolves to one of them and silently decides a
  rendered secret path
- a profile containing a key outside the §5 whitelist → error, naming the key.
  The keys that would change *scope* — `accounts`, `applications`, `secret`,
  `secret_template`, `targets`, `target_sets`, `groups`, `environment`,
  `policies` — get their own message rather than "unknown key", because they are
  a wrong model rather than a typo
- a name that names nothing → error. Every `vault`, `policy`, `group`, `profile`
  and `targets:` entry written anywhere in the file must be declared in the
  section that declares them — target names against the *expanded* estate, since
  a generated name is as real as a written one. An application whose
  `targets: [cdb-root-dv]` names nothing manages nothing, and a run reports
  success over an empty set. A dangling `vault:` is the dangerous one: it does
  not stay dangling, it falls back to `defaults.vault`, and the tool then
  rotates a production password into whatever that is
- a binding with a secret ref, no store named for it anywhere — not the ref's own
  prefix, not the entry, an override, the target, or `defaults.vault` — **and**
  `vaults:` declaring nothing at all → error (C15). A profile's `vault:`
  and `SOPULI_VAULT` are both still able to complete a binding like this, since
  neither is consulted until a run picks one (§5, §9) — but only by naming a
  store the file declared, and there is nothing here to name. Where `vaults:`
  *does* declare a store, the same ungrounded binding is left alone: its
  `vault` resolves to `None`, `config show --resolved` renders it as `-`, and
  the first command that actually needs a store is where the exact answer
  belongs (invariant 4) — see §3's binding chain and `config/bindings.py`.
  **That answer is `config/binding_stores.py`:** a command that needs a
  store calls `complete()`, which fills the gap from `SOPULI_VAULT` (layer 2) or
  the active profile's `vault:` (layer 3) and validates the name against
  `vaults:`, then `refuse_unresolved()`, which is invariant 4's plan-time
  refusal. It **fills gaps and never overrides** — a binding that resolved a
  store at load keeps it, so an exported variable cannot repoint a rotation at a
  different vault. `config show --resolved` deliberately does *not* call it, and
  still renders `-`: it describes the file, not a run
- `charset: custom` whose `allow:` contains `"` → error (invariant 11), or a
  control character, `CHR(0)` included (`02-oracle-privileges.md` §4). The
  generator applies those rules to what it produces; this applies them to the
  alphabet it produces *from*, which is the only place a config file can name such
  a character
- a `require:` block no password could satisfy → error: more characters demanded
  than `length` allows, or a class the policy's alphabet does not contain —
  `require: { special: N }` against `alnum`, and equally against a
  `charset: custom` whose `allow:` has no punctuation. Both would leave generation
  looping rather than failing
- `first_char: alpha` against an alphabet with no letters → error, for the same
  reason and with no `require:` block needed to reach it
- `--profile` or `SOPULI_PROFILE` naming a profile that does not exist → error,
  never a silent fallback to defaults
- a profile name matching any target's `environment` value → warning
  (`SOPULI-W037`), explaining that a profile does not select targets
- a `vaults:` entry whose `type` names a backend that is not installed → warning,
  naming the store, the type and the extra that supplies it (ADR-006, E4). Not an
  error: nothing about the file is wrong, and `01-configuration.md` §3a has
  where it stops being a warning
- a `vaults:` entry with `tls.verify: false` → warning, naming the store,
  carrying `SOPULI-W004` and repeated on **every run** rather than only at
  `config validate` (ADR-005). Not an error: an internal CA nobody has
  distributed yet is a real situation, and a tool that refused would be unusable
  exactly where an operator most needs it to say what it is doing
- a PostgreSQL target whose `sslmode` does not verify the server (`disable`,
  `allow`, `prefer` or `require`), or a MySQL target whose `ssl_mode` does not
  (`DISABLED`, `PREFERRED` or `REQUIRED`) → warning, once per target, carrying
  `SOPULI-W058` and repeated on every run, for the reason `SOPULI-W004` is
- a `tls.client_key` with no `tls.client_cert` beside it → error. The reverse is
  allowed: a client certificate may be written alone when the file holds both
  halves, which is an ordinary way to write mutual TLS, but a key with no
  certificate presents nothing and is an edit that stopped halfway
- `timeout_s: 0` or negative → error, rather than being read as "no timeout".
  Waiting forever is what the key exists to prevent, because the advisory lock
  is held for as long as the request is outstanding. Omitting the key is how you
  ask for the backend's own default
- `VAULT_SKIP_VERIFY` set and non-empty → error (§6), naming
  `vaults.*.tls.verify` and what to write instead
- a key that was removed → error, naming the key and why it was removed (§9b).
  A profile's `log_level`, `log_file`, `verify:` and `rotation:`, and a policy's
  `verify:` and `rotation:`. No run read any of them. `--strategy`,
  `--max-age-days`, `--method` and `--lockout-margin` set what the last four named
- config file **accessible** to others → refuse to run (P4). Wider than "readable"
  on purpose: the file holds no secrets (C5), so the risk it carries is
  *tampering*, and a group-writable config is the worse version of that — anyone
  who can write it can repoint `secret_template` at a path they control, and the
  tool will faithfully rotate a production password into it — no read access
  required. POSIX therefore refuses any `0o077` bit, and Windows refuses any ACE
  granting read *or* write to a SID outside {owner, `OWNER RIGHTS`,
  `CREATOR OWNER`, `SYSTEM`, `Administrators`}. `OWNER RIGHTS` (`S-1-3-4`) and
  `CREATOR OWNER` (`S-1-3-0`) are not accounts — they resolve to whoever owns
  the file, and a file created under `%TEMP%` commonly inherits the former and
  no explicit ACE for the user at all. Rights that grant neither content access
  nor control — `READ_CONTROL`, `SYNCHRONIZE`, `FILE_READ_ATTRIBUTES` — do not
  count, so the check fires on real exposure rather than on incidental bits
- config file **owned by another user** → refuse to run (P4). The access
  check cannot see this: the owner of a `0600` file, or of a file whose DACL
  grants only its owner, can still rewrite it. On POSIX a config file must be
  owned by the effective user or by root. Otherwise `sudo sopuli` in a
  directory another user controls would read that user's `./sopuli.yaml`,
  which sets `secret_template` and `runtime.oracle.client_lib_dir`. Under
  `sudo` the effective user is root, so a config file you own is refused there
  too: run as yourself, or chown the file to root. On Windows it must be owned
  by the user in the process token, by `Administrators` or by `SYSTEM`. A
  standard user can create a folder under `%PROGRAMDATA%`, which the config
  search reads, and owns the files they put there. An elevated run keeps the
  user's own SID in its token, so a config the user owns passes elevated too,
  and a file an elevated administrator creates is owned by `Administrators`.
  The file is opened once, and the owner and the mode or DACL are read from
  that open file, so a file renamed over the path, or a junction re-pointed,
  after the open is not the one checked. Only the config file and the file
  store's file are checked for their owner. A wallet is often owned
  by the `oracle` user, and `--vault-token-file` under `sudo` names the invoking
  user's file

---

## 11. Open decisions

| # | Question | Current proposal |
|---|---|---|
| C1 | ~~Name of the binding section~~ | **decided: `applications`**, with the inline single-application form as the default shape. Reasons: [C1](../decisions/log.md#c1) |
| C2 | ~~Selector syntax~~ | **decided** (#615): `--select k=v` over labels, plus `match:` in groups. Reasons: [C2](../decisions/log.md#c2) |
| C3 | ~~Should secret templates support arbitrary expressions?~~ | **decided** (#615): no — fixed token list plus labels. Reasons: [C3](../decisions/log.md#c3) |
| C4 | ~~Per-account overrides inside an application entry~~ | **decided** (#640): none. An account with different settings gets an application entry of its own, and the loader refuses the per-account shapes (§2). Reasons: [C4](../decisions/log.md#c4) |
| C5 | ~~Config encryption at rest~~ | **decided** (#615): out of scope; config holds no secrets by construction. Reasons: [C5](../decisions/log.md#c5) |
| C6 | Multiple vaults for one application (mirror writes) | defer to a later use case |
| C7 | ~~Should `target_sets` allow more than two nesting levels?~~ | **decided: no** — write a second set (§4 rules 2, 6 and 7). Reasons: [C7](../decisions/log.md#c7) |
| C8 | ~~Do explicit `targets:` need labels, or is `environment` enough?~~ | **decided: labels are allowed on them**. Reasons: [C8](../decisions/log.md#c8) |
| C9 | ~~How does the file point at vault auth material, and at the database admin credential?~~ | **decided** (§3a), in #27. One grammar, two vocabularies: `{ method: ..., ...method-specific keys }`; vault auth material is a MaterialRef. Reasons: [C9](../decisions/log.md#c9) |
| C10 | ~~What are profiles for?~~ | **decided: run context, not target selection** (§5). Reasons: [C10](../decisions/log.md#c10) |
| C11 | ~~Should `--profile` be composable (several at once)?~~ | **decided** (#615): no — one active profile, no inheritance. Reasons: [C11](../decisions/log.md#c11) |
| C12 | ~~Ship a built-in `interactive` profile as the implicit default?~~ | **decided: no** (#615). Reasons: [C12](../decisions/log.md#c12) |
| C13 | ~~Is `vault:` under `defaults:` and in a profile a store *name* or a block?~~ | **decided: a name, everywhere** (§3a, §5), in #31. Reasons: [C13](../decisions/log.md#c13) |
| C14 | ~~What are the `@version=` and `@stage=` vocabularies, and who owns them?~~ | **decided: the tool owns both** (§7), in #40. Reasons: [C14](../decisions/log.md#c14) |
| C15 | ~~A binding names a secret and no store, anywhere — refuse, warn, or leave it to plan time?~~ | **decided in #118: mostly plan time, refused only when nothing could ever complete it** (§10). Reasons: [C15](../decisions/log.md#c15) |
| C16 | ~~What does `--vault-token` take? Every document treated it as a step in a chain and none said what an operator types after it~~ | **decided: nothing.** `--vault-token-file PATH` instead, and a bare `--vault-token` is refused. See [ADR-007](../decisions/adr-007-vault-token-flag.md). Reasons: [C16](../decisions/log.md#c16) |
| C17 | ~~P5 requires confirmation "by default" when a target is `environment: prod` or the blast radius exceeds `max_targets`; §9 forbids a built-in that joins a ratchet. Both are binding and they cannot both hold~~ | **decided: §9 governs, and P5 is reworded** (#294). Reasons: [C17](../decisions/log.md#c17) |
| C18 | ~~Should the tool tell Kubernetes about a new password, and how?~~ | **decided** (#1702): an application's `kubernetes:` block names the ExternalSecret that ESO refreshes after a promotion (§3). Reasons: [C18](../decisions/log.md#c18) |
| C19 | ~~Where there is no ESO, should the tool write one key of an existing Kubernetes Secret itself?~~ | **decided** (#1704): yes, the `kubernetes:` block's `secret` and `key` (§3). Reasons: [C19](../decisions/log.md#c19) |
| C20 | May a PostgreSQL target's `dsn` name Supabase's pooler, Supavisor, in session mode? Supabase's direct host has only an IPv6 address on the free plan | **open** (#1892). Until it is decided, a `dsn` names the server (§*`postgres:` on a target*, #1045). #1892 lists what support would need: the query budget sent as a `SET`, an encryption check on the tool's own hop, and the login name `<role>.<project-ref>` |
