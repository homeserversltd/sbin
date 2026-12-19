# Owner console session

The console supervises the owner's Sway session and exposes commands to restart
Sunshine or SDDM. The Wayland entry point
invokes `/usr/local/sbin/agathodaimon/cli.py console session`; that long-lived
owner process supervises Sway without changing SDDM configuration.

## CLI surface

- `console session` launches Sway as the owner. A child that exits in less than
  five seconds is relaunched with exponential backoff from one to thirty
  seconds; a longer-lived child resets the delay. The runtime directory must
  be owner-owned and private.
- `console session --print` prints Sway's computed launch argv and environment
  changes without launching a session process.
- `console restart stream` restarts the owner's Sunshine user unit;
  `console restart seat` restarts SDDM. Each degree requires its unit to exist
  and reads its active state back after the restart.
