# Phase 1 authentication notes

The Kerio Control VPN Client 9.6.1 Linux binary confirms the following control messages:

- `0x01` USERNAME
- `0x02` PASSWORD
- `0x03` OK
- `0x04` ERR
- `0x0A` Q_KEEPALIVE
- `0x16` VERSION

The official 9.6.1 client constructs USERNAME and PASSWORD payloads as the string byte length plus one byte for a trailing NUL. Phase 1 uses UTF-8 plus a final `00` byte.

Observed high-level login flow in the official client:

`VERSION -> VERSION -> USERNAME -> OK -> PASSWORD -> OK/ERR`

For the authentication response, the official client treats an ERR at the password stage as Authentication Failed.

This implementation is intended for interoperability testing with a Kerio Control server you are authorized to use.
