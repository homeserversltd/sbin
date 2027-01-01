# Xenia staff run boundary

`caduceus-xenos-run install <id>` makes a registered release guest available
and checks that the running guest reports the selected release. It uses the
pinned release or the newest release on the registered branch. `uninstall <id>`
removes the managed service and retains the guest's directory. Both verbs refuse
own-service and clone entries, return one `appliance.xenia.install.v1` JSON
object, and exit 0 on success, 1 on failure or 2 on refusal. `--dry-run` reads
without writing; `changed` reports whether work would be needed. If nothing
needs to change, `install` does not restart the guest.

The release receipt reports `source` as `forge` or `candidate` and includes
`candidate_url` when a GitHub fallback is selected.

The launcher runs clone commands against an existing clone at
`/var/lib/xenia/<id>/`.

The launcher has six verbs:

- `caduceus-xenos-run <id> band <band>` runs `<clone>/staff/cli.py <band>` as `caduceus:caduceus` with the only supplementary group set to `xenia` (the shared clone group that keeps the `0750` seat readable). The guest receives the original stdin, clone cwd, `HOME=/var/lib/caduceus`, and only the declared Xenia environment.
- `caduceus-xenos-run <id> exec <absolute-path> [literal-args...]` remains root only long enough to validate the clone's in-place `permissions/xenia` table, require an exact command-and-arguments grant, and run that one command. Invalid files, sudoers syntax, grantees, paths, wildcards, and argument mismatches refuse; they never warn and continue.
- `caduceus-xenos-run seat <id>` validates the id against `/etc/appliance/xenia.json` `xenoi`, reads the owner only from that entry's `install.owner`, and creates or corrects the real `/var/lib/xenia/<id>` directory to mode `0750` and that non-root passwd account's uid/gid. It takes no owner argument. Its JSON receipt reports `ok`, `id`, `path`, `owner`, and whether state changed; an already-converged seat reports `changed: false`.
- `caduceus-xenos-run census <id>` requires a registered xenos and observes only `<id>.service`'s systemd ControlGroup, its recursive `cgroup.procs`, those processes' socket fd inodes, and matching LISTEN rows in `/proc/net/tcp`, `tcp6`, and `unix`. It returns only loopback listeners with numeric inodes (`port: null` for Unix sockets). A missing unit or non-process xenos returns an empty listener list; a failed observation returns a named `first_missing_signal` refusal and a nonzero status.
- `caduceus-xenos-run install <id>` makes the selected release guest available.
- `caduceus-xenos-run uninstall <id>` removes the managed unit and retains the seat.

The POSIX shell entry point remains thin and resolves its adjacent Python launcher from the shelf. For clone execution Python owns bounded sudoers parsing, `lstat` checks, exact argv comparison, process-group timeout, captured output, and the explicit `setgroups`/`setgid`/`setuid` privilege drop. This avoids depending on `setpriv` in an appliance image. `visudo` is resolved at run time from `/usr/sbin/visudo` and then `/usr/bin/visudo`; absence refuses. The clone verbs add no systemd unit or sudoers grant.

## Guest staff kit

The guest staff kit consists of `templates/xenos-guest-staff/cli.py` and
`templates/xenos-guest-staff/_envelope.py` at the `sbin` repository root. A
guest band copies them into its `staff/` directory and can use
`from _envelope import read, attach` without an importable `agathodaimon`
package.

## Output boundary

The Caduceus snake's existing 64 KiB output cap is smaller than a guest band's possible output. That outer cap is unchanged here.

## Authorization

Permission to invoke the launcher does not grant permission to run a guest
command. The launcher still checks whether the guest command is allowed.
