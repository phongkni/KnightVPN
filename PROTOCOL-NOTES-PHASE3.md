# Protocol notes - Phase 3

The protocol-v4 initial configuration request was reconstructed from the official
Kerio Control VPN Client 9.6.1/9306 Linux executable supplied for compatibility
analysis.

Control frame format remains:

```
4B <length LE16> <type> <payload>
```

The Q_IPCONFIG frame type is `0x05`. With the 160-byte v4 payload the complete
frame length is 164 (`0x00A4`), so the safe, non-secret prefix begins:

```
4B A4 00 05
00 00 01 00 09 06 01 24 5A 00 00 00 02 4C 69 6E 75 78 00 ...
```

The last 16 payload bytes are a freshly generated AES-128 key and are never
written to diagnostic logs.

Observed initial control sequence:

```
VERSION (0x16)
USERNAME (0x01) -> OK (0x03)
PASSWORD (0x02) -> OK (0x03)
Q_IPCONFIG (0x05)
R_IPCONFIG (0x06) or ERR (0x04)
```

Q_KEYCHANGE (`0x08`) is not the initial configuration message; it is used later
for re-keying an established session.
