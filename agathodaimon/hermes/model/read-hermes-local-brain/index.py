"""Read whether the default Hermes profile uses the local brain slot."""
from __future__ import annotations

from agathodaimon import _envelope
from agathodaimon.hermes.model import _common
from agathodaimon.lib.receipts.index import emit


def main(arguments=None):
    receipt = dict(_common.model_facts({}), auth_present=False,
                   saved_config_present=False, brain_slot_model=None)
    try:
        _envelope.read(quiet_on_tty=True)
        receipt.update(_common.read_state(_common.root()))
    except _common.STATE_ERRORS:
        return emit(dict(receipt, ok=False, firstMissingSignal="hermes-local-brain-read-failed"))
    return emit(dict(receipt, ok=True, firstMissingSignal="none"))
