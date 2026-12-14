# Upgrading

This page says what to do when you move to a new release. It covers each
change to the beta part of the tool that you may have to act on:

- the config format;
- where and how the tool stores records in the vault, which
  [UC-1 §3](use-cases/uc-01-app-credential-sync.md#records-in-the-store)
  lists;
- exit codes;
- the JSON output's schemas.

The README's *Status* says which part of the tool is beta. [The
changelog](../CHANGELOG.md) lists every change, and this page adds what to do
about the ones above. A release with nothing here needs nothing from you.

Read every section between the release you have and the one you are moving to,
oldest first.

## Unreleased

Nothing to do.

## 0.99.0

**Oracle: a `dsn` with a login in front is refused.** A config whose Oracle
`dsn` holds `user/password@` or `user@`, such as
`scott/tiger@db.example.com:1521/ALPHA`, no longer loads (#1865). The message
names the target and does not repeat the value. The tool never logged in with
that password: it always passes the login from `admin:` or `run_as:`. So
delete the `user/password@` part, and no connection changes. Then remove the
password from wherever else the file has been copied, and change it if others
could read the file. An Easy Connect `dsn` whose parameters hold an `@`, such
as a `wallet_location` path, is refused too, because it cannot be told from a
login. Move that path into a connect descriptor or a TNS alias.

## 0.97.1

**Windows: a config file or a `file` store file must be owned by you or by an
administrator.** The tool now refuses one owned by another user, as it already
did on Linux and macOS (#1849). The owner may be the user that runs the tool,
`Administrators` or `SYSTEM`. A file an installer or another account created
may be refused with `owned by another user` on the first run. To fix it,
copy the file, as the user that runs the tool, to a place only that user can
reach, and use the copy.

**PostgreSQL: a declared name no longer reaches a role spelled another way.**
Role names are case-sensitive on PostgreSQL. A declared `acme_app` or
`ACME_APP` names the role `acme_app`. A role created with quotes, such as
`"ACME_APP"` or `"Acme_App"`, is now refused unless the config spells it
exactly as the server does (#1850). The message gives the server's spelling.
If that role is the one you mean, write it in the config with that spelling.

**Three new refusals (#1852).** Each stops a run before anything changes:

- **`one_time_link`:** a Yopass server whose `PUBLIC_URL` names another host
  than `base_url`'s is refused, because the link carries the key. If the
  server sits behind a proxy with a public name, write that host as
  `delivery.one_time_link.public_host`.
- **MySQL:** a server whose `caching_sha2_password_digest_rounds` is above
  100,000 is refused at plan time, exit 5, by a command that sets a
  password. Lower the variable, or ask for a higher bound.
- **SQL Server seen reset:** a policy whose `allow:` set holds a character
  that looks like `'`, such as `’`, is refused, as `'` already was. Remove it
  from the set.
