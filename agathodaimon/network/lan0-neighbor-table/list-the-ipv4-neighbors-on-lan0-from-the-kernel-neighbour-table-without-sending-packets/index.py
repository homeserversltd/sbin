"""Read the IPv4 neighbor table on lan0. Fields: none."""

from agathodaimon.lib.lan0_neighbor_table import answer, read


def main(argv=None):
    return answer(read)
