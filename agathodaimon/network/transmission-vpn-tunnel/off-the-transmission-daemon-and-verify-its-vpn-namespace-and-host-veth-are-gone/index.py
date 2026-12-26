"""Stop the native Transmission unit and verify the VPN namespace and host veth are gone."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.transmission.down.index",
    band="network/transmission-vpn-tunnel/off-the-transmission-daemon-and-verify-its-vpn-namespace-and-host-veth-are-gone",
)


if __name__ == "__main__":
    raise SystemExit(main())
