"""Schedule the restart of one currently listed name after two seconds."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.appliance.restart.index",
    band="appliance/restartable-services/restart-one-listed-face-or-guest-service-by-its-restartable-name",
)
