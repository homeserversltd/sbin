"""Sign one child sub-CA CSR with the HomeServer's standing root."""
from agathodaimon.lib.house_ca import index as ca


def main(argv=None):
    return ca.child_sub_ca_stop(ca.sign_child_sub_ca, fields={"csr_pem": "csrPem", "owner_mac": "owner_mac"})