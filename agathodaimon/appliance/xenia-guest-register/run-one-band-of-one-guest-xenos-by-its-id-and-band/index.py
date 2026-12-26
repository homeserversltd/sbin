"""Thin Caduceus staff-envelope caller for caduceus-xenos-run."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.xenos.run.index",
    band="appliance/xenia-guest-register/run-one-band-of-one-guest-xenos-by-its-id-and-band",
)


if __name__ == "__main__":
    raise SystemExit(main())
