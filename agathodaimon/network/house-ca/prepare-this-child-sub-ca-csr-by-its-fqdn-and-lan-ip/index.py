"""Prepare a CSR using a key that stays on this child."""
from agathodaimon.lib.house_ca import index as ca


def main(argv=None):
    return ca.child_sub_ca_stop(ca.prepare_child_sub_ca_csr)