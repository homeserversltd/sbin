from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.transmission.keys.index",
    band="network/transmission-service-keys/rotate-the-transmission-daemon-login-password-to-a-newly-generated-one",
    action="rotate",
    service="transmission",
)


if __name__ == "__main__":
    raise SystemExit(main())
