# Agathodaimon

Use `caduceus` for human-readable appliance commands and as the primary HTTP
interface. `agathodaimon` is the local JSON staff backend; `--help` prints JSON
at every level, and `--version` prints the staff version. A direct call to a
PIN-protected stop as the unprivileged `owner` account refuses with
`exousia-root-or-caduceus-required` and points to the corresponding `caduceus` command.

## Invocation and input

- **Space form:** `agathodaimon <noun…> <verb> [--field value …] [< envelope]`
  accepts typed long options for payload fields declared by the intent seat.
- **Slash form:** `agathodaimon <band> [json]` takes a slash-separated path and
  accepts a JSON request as one argument or on stdin. Apart from standalone
  `--help`, it refuses `--` options with exit 2 and
  `agathodaimon-slash-form-rejects-options`; use space form for options.

Bare JSON objects are wrapped in `caduceus.staff.v1` envelopes. Piped JSON
input is capped at 4 MiB (`agathodaimon-envelope-input-too-large`). Required
payload fields are checked before PIN authentication.

## Dispatch and dry runs

- A chord is a leaf without an `index.py` that resolves `serve` from its
  `index.json` or the compiled intent seat.
- A stop declaring `"hand": "envelope"` receives the request on stdin and
  is called with empty argv.
- `--dry-run` requires `"dry-run": true` in the leaf, with agreement from any
  resolved intent seat, or `"dry-run": "seat"` with `true` in that seat.
  Undeclared targets refuse it; for legacy argv stops, a true request field
  is passed as the bare `--dry-run` flag.

Stops with an empty `sclerite.features` map publish no Caduceus crossings.
`keyman secret get` and `keyman secret run` are local root CLI commands, not
Caduceus HTTP routes. These commands can return raw output rather than JSON.
