"""Sign one child sub-CA CSR with the HomeServer's standing root."""
from importlib import import_module

ca = import_module("agathodaimon.network.cert.house-ca._ca")


def main(argv=None):
    return ca.child_sub_ca_stop(ca.sign_child_sub_ca, fields={"csr_pem": "csrPem", "owner_mac": "owner_mac"})