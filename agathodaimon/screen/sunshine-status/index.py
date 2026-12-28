"""Report Sunshine's local service and pairing state."""
from agathodaimon.lib import sunshine


def _status(payload, password, result):
    with sunshine.Client(password) as client:
        try:
            client.require_running()
            pending = client.pending()
            clients = client.clients()
            result["pending_pairings"] = [row for row in pending if client.public(row["id"])]
            result["paired_clients"] = [
                {"name": client.public(row["name"]), "uuid": row["uuid"]}
                for row in clients if client.public(row["uuid"])
            ]
        except sunshine.Refusal as error:
            result["auth_required"] = str(error) == sunshine.AUTH_REQUIRED
            raise
        finally:
            result["running"] = client.running


def main(argv=None):
    return sunshine.serve(_status, (), {
        "running": False, "auth_required": False, "pending_pairings": [], "paired_clients": [],
    })
