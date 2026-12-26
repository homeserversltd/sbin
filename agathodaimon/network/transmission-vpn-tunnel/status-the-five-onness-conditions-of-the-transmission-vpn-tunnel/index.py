"""Read the single five-condition Transmission onness projection."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.transmission.status.index",
    band="network/transmission-vpn-tunnel/status-the-five-onness-conditions-of-the-transmission-vpn-tunnel",
)


if __name__ == "__main__":
    raise SystemExit(main())
