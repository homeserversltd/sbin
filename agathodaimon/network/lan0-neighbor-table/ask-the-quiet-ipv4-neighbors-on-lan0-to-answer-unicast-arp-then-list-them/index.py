"""Ask quiet lan0 IPv4 neighbors once by unicast ARP (CAP_NET_RAW), then read. Fields: none."""

from agathodaimon.lib.lan0_neighbor_table import answer, probe


def main(argv=None):
    return answer(probe)
