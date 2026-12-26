from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.transmission.keys.index",
    band="network/transmission-service-keys/set-the-username-and-password-of-a-transmission-service-other-than-the-daemon",
    action="replace",
)


if __name__ == "__main__":
    raise SystemExit(main())
