"""Release the hold on NAS backup synchronization."""
from agathodaimon.storage.nas.sync_entry import main_for

def main(argv=None):
    return main_for("release")

if __name__ == "__main__":
    raise SystemExit(main())
