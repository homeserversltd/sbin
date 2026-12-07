"""Update one Hermes dashboard config using its round-trip YAML editor."""
from io import StringIO
import json
from pathlib import Path
import sys

# Isolated Python omits both the installed agent and the staff source trees.
sys.path.insert(0, "/opt/hermes/hermes-agent")
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from agathodaimon._nidus.write import atomic_replace
from hermes_yaml import roundtrip_yaml


def main():
    if len(sys.argv) != 2:
        return 2
    path = Path(sys.argv[1])
    data = json.load(sys.stdin)
    if not isinstance(data, dict) or not isinstance(data.get("password"), str) or not isinstance(data.get("secret"), str):
        return 2
    yaml = roundtrip_yaml()
    with path.open("r", encoding="utf-8") as stream:
        config = yaml.load(stream)
    if not isinstance(config, dict):
        return 2
    dashboard = config.setdefault("dashboard", {})
    if not isinstance(dashboard, dict):
        return 2
    auth = dashboard.setdefault("basic_auth", {})
    if not isinstance(auth, dict):
        return 2
    auth["password"] = data["password"]
    auth["secret"] = data["secret"]
    auth.pop("password_hash", None)
    with StringIO() as stream:
        yaml.dump(config, stream)
        atomic_replace(path, stream.getvalue().encode("utf-8"), 0o600, prefix=".dashboard-login-")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
