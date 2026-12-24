![sbin — The system administration toolkit behind your appliance](assets/hero.png)

# sbin

**The system administration toolkit behind your HomeServer.** `sbin` holds the Python staff (`agathodaimon`) and shell utilities that manage certificates, Tailscale and DHCP configuration, transactional NAS storage setup, and hardware checks across Sovereign 3 appliances.

## Why sbin exists

Ad-hoc admin scripts drift fast: one partial write leaves a broken Nginx file, two concurrent runs step on each other, and nobody knows what actually changed.

`sbin` puts every system change behind one disciplined contract. Preconditions are checked first, an exclusive lock prevents races, changes are written atomically with rollback support, and every run returns one structured receipt.

## How it works

![How sbin runs a system change: Validate, Lock, Apply, Report](assets/how-it-works.png)

1. **Validate** — Check appliance configuration and preconditions before touching the system.
2. **Lock** — Hold an exclusive run lock so concurrent operations never collide.
3. **Apply** — Write configuration and storage changes atomically with rollback support.
4. **Report** — Return one structured receipt recording what ran and what changed.

## What's inside

### The staff

`agathodaimon/cli.py` is the primary staff surface. Invoke it as
`python3 agathodaimon/cli.py <noun…> <verb> [--field value …] [< envelope]`;
use `--help` at each level to discover its declared stops. See
[`agathodaimon/README.md`](agathodaimon/README.md) for the hand and envelope forms.
Its declared stops cover appliance operations including networking, credentials,
storage, and recovery.

## Part of the Sovereign 3

`sbin` is part of the **Sovereign 3** appliance suite from **HOMESERVER LLC**:

- **[Coronatio](https://github.com/HOMESERVERSLTD/coronatio)** — The Rust front-door portal for your house
- **[Harmonia](https://github.com/HOMESERVERSLTD/harmonia)** — Self-healing updates for appliances you own
- **[Caduceus](https://github.com/HOMESERVERSLTD/caduceus)** — One verified control plane across web, CLI, and desktop
- **[Keyman](https://github.com/HOMESERVERSLTD/keyman)** — Local-only credential vault with zero cloud accounts
- **[Noesis](https://github.com/HOMESERVERSLTD/noesis)** — Private AI workbench running on your own hardware
- **[Rebis](https://github.com/HOMESERVERSLTD/rebis)** — Fail-closed network posture for appliances on the road
- **[Vault](https://github.com/HOMESERVERSLTD/vault)** — Encrypted NAS storage and VPN-isolated services

Learn more at **[arpaservers.com](https://arpaservers.com)**.

## License

`sbin` is licensed under the **Business Source License 1.1**, converting to the **GNU Affero General Public License v3.0** three years after each version's release. See [license](license) for the full terms.
