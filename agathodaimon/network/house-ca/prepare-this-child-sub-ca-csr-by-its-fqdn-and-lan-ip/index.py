"""Prepare a CSR using a key that stays on this child."""
from importlib import import_module

ca = import_module("agathodaimon.network.cert.house-ca._ca")


def main(argv=None):
    return ca.child_sub_ca_stop(ca.prepare_child_sub_ca_csr)