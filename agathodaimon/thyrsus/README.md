# Thyrsus

The household forge is always `git.home.arpa`. Enable `thyrsus.enabled` in
`/etc/appliance/config.json`; `thyrsus.forge`, when present, is `git.home.arpa`.

Send each verb a staff envelope on stdin, with the five kernel fields `schema`,
`intent_id`, `transition`, `version` and `timestamp`. For example:

```
printf '%s\n' '{"schema":"caduceus.staff.v1","intent_id":"example-propose","transition":"thyrsus/propose","version":"1.0.0","timestamp":"2026-01-01T00:00:00Z","payload":{"repo":"/path/to/repo","message":"Describe the change"}}' | cli.py thyrsus propose
printf '%s\n' '{"schema":"caduceus.staff.v1","intent_id":"example-admit","transition":"thyrsus/admit","version":"1.0.0","timestamp":"2026-01-01T00:00:00Z","payload":{"repo":"/path/to/repo","pr":1}}' | cli.py thyrsus admit
printf '%s\n' '{"schema":"caduceus.staff.v1","intent_id":"example-forge","transition":"thyrsus/forge","version":"1.0.0","timestamp":"2026-01-01T00:00:00Z","payload":{}}' | cli.py thyrsus forge
printf '%s\n' '{"schema":"caduceus.staff.v1","intent_id":"example-new-tab","transition":"thyrsus/new-tab","version":"1.0.0","timestamp":"2026-01-01T00:00:00Z","payload":{"id":"example","into":"/absolute/directory"}}' | cli.py thyrsus new-tab
```

For `cli.py thyrsus forge-token`, a trusted caller supplies the same envelope
on stdin with transition `thyrsus/forge-token` and payload field `token`.
On HomeSI, use a token from your HomeServer's Forgejo. The setter stores it
under the `owner` login in Keyman, leaving the rollout file untouched. A missing
or locked vault makes the setter refuse with `thyrsus-vault-locked`; Thyrsus
never opens the vault. Keep the token out of command arguments and shell history.

`propose` and `admit` take the namespace and repository name from the worktree's
`origin`, not from the local folder or the token's login. `origin` must name
`git.home.arpa` and one namespace/repository pair, for example
`https://git.home.arpa/myorg/project.git`. The SSH forms
`ssh://git@git.home.arpa/myorg/project.git` and `git@git.home.arpa:myorg/project.git`
can identify the same repository, but Thyrsus uses HTTPS for the push and API.
It refuses a missing or invalid `origin` before any Git or Forgejo write.

Before creating a branch or staging changes, `propose` checks that the forge is
reachable and the remote repository is not empty (`thyrsus-repo-empty`). It
also checks that the default branch is declared and exists
(`thyrsus-base-branch-missing`). It does not initialize or repair the base branch.

After those checks, `propose` creates a branch, stages everything, commits,
pushes the topic branch, and opens a pull request. Git keeps any configured
`user.name` or `user.email`. For each missing or blank field it uses the
corresponding part of `HomeServer <owner@home.arpa>` for this commit only,
without writing Git configuration. The branch you started on never moves.
With nothing to propose, it restores the original checkout and removes the
newly created branch if it exists.

An absent or null branch generates `thyrsus/<UTC yyyymmdd-hhmmss>`. Read `ok`,
`branch`, `pr_url` and `first_missing_signal`; show the human the pull request URL.
A failed push or pull request never reports success. Earlier local commits,
branches and any successful push remain in place; `attempt` reports the
completed steps. There is no automatic rollback or hidden retry.

Send the `admit` envelope only with the customer's approval for the pull request
or their standing permission. A non-administrative route does not grant permission to merge.
This merges through Forgejo and reads its merged state back; read `ok`,
`merged_sha` and `first_missing_signal`.

The Forgejo token rests encrypted in Keyman at `/vault/.keys/forgejo_token.key`.
Thyrsus uses a regular, nonempty vault entry first. When that entry is missing,
empty, or not a regular file, it can read the rollout fallback `/etc/default/forgejo`
(`FORGEJO_TOKEN` and optional `FORGEJO_USERNAME`, which defaults to `owner`). If
no usable credential can be read, the operation refuses with `thyrsus-token-absent`.

`cli.py thyrsus forge` reports `forge`, `token_present` and `reachable` without
exporting a key or writing a deed log. Presence is not proof that a token can
be exported or used. An HTTP response can establish reachability even if it
does not establish authentication or readiness to merge.

`new-tab`, with optional `display` in its payload, creates a tab's source
repository and pushes its initial `main` branch. The directory must already
exist and belong to its custodian. The remote is created under the token's
authenticated login. The id is a lowercase slug of 2–40
letters, digits and hyphens. Read `repo_url`, `path`, `next`, `first_missing_signal`
and `attempt`. This command does not add the tab to HomeServer. If a later step
fails, the created repository and any local work remain; inspect `attempt`
before trying again.

Privileged callers use the declared staff bands `thyrsus/propose`,
`thyrsus/admit`, `thyrsus/forge-token`, `thyrsus/new-tab` and `thyrsus/forge`, with the ordinary
staff envelope on stdin. Payloads are respectively `{repo,message,branch?}`,
`{repo,pr}`, `{token}`, `{id,into,display?}` and `{}`. Hand calls use the same
stdin envelope form.
Only `forge-token` is administrative. `new-tab`, `propose`, `admit`, and `forge`
are non-administrative. Credentials are read within the privileged crossing.
Git runs with the custodian's user ID, groups, and home directory: `owner` on HomeServer; `owner` or `hermes` on HomeSI
and test HomeSI. A `hermes` worktree cannot be inside the assistant's private
`/home/hermes/.hermes` state or under `/home/owner`.

The Git helper consumes an inherited pipe for one Git call;
no secret environment variable or authenticated URL is written. Each deed emits
one metadata line to `/var/log/appliance/appliance.log`; replies go only home.
