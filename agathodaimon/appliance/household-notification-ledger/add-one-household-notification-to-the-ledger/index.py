"""Post one complete notification through the local Caduceus door."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.notify.post.index",
    band="appliance/household-notification-ledger/add-one-household-notification-to-the-ledger",
)
