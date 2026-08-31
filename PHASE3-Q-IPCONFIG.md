# KnightVPN Phase 3 - Q_IPCONFIG / R_IPCONFIG

Target: Visual Studio 2019, C# 7.3, .NET Framework 4.7.2.

## Why Phase 2 timed out

Further inspection of the official Kerio Control VPN Client 9.6.1 Linux binary showed that after PASSWORD -> OK, the client does not wait for the server to push R_IPCONFIG. It first creates the initial AES-GCM context and sends control message `0x05` (Q_IPCONFIG). Only then does it wait for `0x06` (R_IPCONFIG).

`0x08` Q_KEYCHANGE is used later to re-key an already established session, not for the first VPN configuration request.

## Protocol-v4 Q_IPCONFIG payload

Phase 3 sends a 160-byte payload derived from the official 9.6.1/9306 Linux client:

- bytes 0..1: previous CEP interval, zero for a first request
- byte 2: format 1
- byte 3: initial cipher slot 0
- bytes 4..8: client 9.6.1 build 9306
- bytes 9..12: Linux compatibility platform family
- bytes 13..140: NUL-padded `Linux` platform string
- bytes 141..143: AES-GCM descriptor 16/12/16
- bytes 144..159: cryptographically random 16-byte AES key

The AES key is sent only inside the already pinned TLS control channel. KnightVPN never writes it to the UI log.

## Expected test

1. Build `Release | x64`.
2. Run KnightVPN.Client.
3. Keep the verified SHA-256 certificate fingerprint.
4. Enter the Kerio VPN username/password.
5. Click `Login + Request Config`.

The desired next result is:

```
TX Q_IPCONFIG: type=0x05, payloadLen=160
FRAME #1: type=0x06 R_IPCONFIG, payloadLen=411
```

If the server returns `0x04 ERR`, copy the log. If R_IPCONFIG is returned, Phase 3 decodes VPN IPv4, subnet mask, DNS, WINS, DNS suffix and CEP interval without applying anything to Windows.

## Safety / side effects

This is a real authenticated VPN configuration request, so the Kerio Control administration UI may briefly show an additional VPN session/IP allocation. Phase 3 does not create a virtual adapter, change local routes/DNS, or start UDP data transport, and the TLS control session is closed when the capture ends.
