# Phase 5 - AES-GCM and passive UDP DATA validation

## Purpose

Phase 4 proved that Kerio Control accepts the 133-byte UDP secret-registration datagram and confirms it through TLS message `SECRET_RECEIVED (0x07)`.

Phase 5 validates the next layer without yet creating a VPN adapter or injecting user traffic.

## Recovered Kerio 9.6.1 UDP types

```text
4B 00 00 <slot> ...   DATA
4B 00 01 00 00 ...   CONNECT / 128-byte secret registration
4B 00 02 00 00        KEEPALIVE
```

For DATA, the bytes following the 4-byte outer header are:

```text
IV[12] | GCM-TAG[16] | CIPHERTEXT[n]
```

The recovered OpenSSL implementation uses AES-128-GCM and no AAD.

## Why Windows CNG

`.NET Framework 4.7.2` has no managed `AesGcm` class. KnightVPN therefore calls the built-in Windows CNG API in `bcrypt.dll`. No OpenSSL DLL and no NuGet crypto package are required.

Before any Kerio username/password is sent, Phase 5 runs the standard AES-GCM NIST test vector:

```text
key       = 16 zero bytes
IV        = 12 zero bytes
plaintext = 16 zero bytes
cipher    = 0388DACE60B6A392F328C2B971B2FE78
tag       = AB6E47D42CEC13BDF53A67B21257BDDF
```

The network test stops if this self-test fails.

## Phase 5 network actions

1. TLS/authenticate on TCP 4090.
2. Send Q_IPCONFIG and retain a volatile copy of the generated AES key.
3. Receive R_IPCONFIG and copy the 128-byte UDP secret.
4. Open one persistent UDP socket.
5. Register the secret and wait for TLS `0x07`.
6. Send only the official unencrypted UDP keepalive `4B00020000`.
7. Listen passively for 10 seconds.
8. If DATA arrives, attempt authenticated AES-GCM decryption.
9. Log only safe metadata. No decrypted application payload is written to the log.

## Expected outcomes

### A. DATA arrives and decrypts

This is the strongest Phase 5 result:

```text
CNG AES-GCM self-test : PASS
SECRET_RECEIVED (TLS 0x07): YES
UDP KEEPALIVE TX : 4B00020000
DATA RX          : 1 or more
DATA decrypt OK  : 1 or more
Bidirectional AES key validated from server DATA: YES
```

This validates the live server-to-client DATA wire layout and that the negotiated AES key can authenticate/decrypt received DATA.

### B. No DATA arrives during the passive window

This is not a failure. With no virtual adapter and no injected IP traffic, the server may simply have nothing to send:

```text
CNG AES-GCM self-test : PASS
SECRET_RECEIVED (TLS 0x07): YES
UDP KEEPALIVE TX : 4B00020000
DATA RX          : 0
Bidirectional AES key validated from server DATA: NOT YET
```

The next controlled step would be to create a known encrypted probe only after the exact sequence/checksum mode is confirmed, or to connect a virtual L3 adapter and generate a tightly controlled packet.

### C. DATA arrives but GCM authentication fails

Do not retry by guessing keys/IVs. Send the full Phase 5 log. This means the outer DATA layout is being observed but the direction-key or another recovered assumption needs additional analysis.

## Sensitive material

KnightVPN never logs:

- password
- AES session key
- 128-byte UDP secret
- IV/tag/ciphertext bytes from live DATA
- decrypted application payload

Volatile key/secret byte arrays are cleared when the diagnostic ends.
