"""Install the child sub-CA and issue this child's HTTPS leaf."""
from importlib import import_module

ca = import_module("agathodaimon.network.cert.house-ca._ca")


def main(argv=None):
    return ca.child_sub_ca_stop(ca.install_child_sub_ca_and_leaf, fields={"sub_ca_pem": "subCaPem", "ca_pem": "caPem"})