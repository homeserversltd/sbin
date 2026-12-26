"""Put a named value into Keyman from an envelope or flat JSON request."""

from agathodaimon._nidus.alias import forward


main = forward(
    "agathodaimon.keyman.secret.put.index",
    band="storage/keyman-vault/set-a-named-value-into-the-keyman-vault-with-an-optional-about-note",
)
