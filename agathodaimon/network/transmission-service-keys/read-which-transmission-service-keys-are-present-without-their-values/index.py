from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.transmission.keys.index",
    band="network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values",
    action="status",
)


if __name__ == "__main__":
    raise SystemExit(main())
