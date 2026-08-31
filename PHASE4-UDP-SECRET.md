# KnightVPN Phase 4 - Kerio UDP :4090 secret handshake

Target: Visual Studio 2019 + C# + .NET Framework 4.7.2.

## Confirmed flow before Phase 4

1. TCP :4090
2. TLS
3. VERSION 0x16 / protocol v4
4. USERNAME 0x01 -> OK 0x03
5. PASSWORD 0x02 -> OK 0x03
6. Q_IPCONFIG 0x05
7. R_IPCONFIG 0x06, 411-byte protocol-v4 layout

## New Phase 4 finding

The last 128 bytes of R_IPCONFIG (offset 0x11B) are retained by the official
Kerio 9.6.1 VPN core and used as the UDP connection secret/token.

The official Linux client constructs a 133-byte UDP datagram:

    offset 0   4B 00 01 00 00   (5-byte header)
    offset 5   128-byte session secret from R_IPCONFIG

It sends this datagram to the same remote IPv4/port used by the Kerio VPN
server (normally UDP :4090), immediately and then roughly every 3 seconds.
The TLS control channel waits for message 0x07, named SECRET_RECEIVED by the
official client. Once 0x07 arrives, secret retransmission stops.

Phase 4 reproduces only this registration/endpoint-discovery handshake.

## Safety boundary

Phase 4 does NOT:
- create a virtual adapter;
- change Windows routes or DNS;
- send encrypted Kerio data packets;
- inject user IP packets;
- send Q_KEYCHANGE;
- print the AES key or 128-byte UDP secret.

The AES key generated in Q_IPCONFIG remains in memory only for the duration of
the session and is cleared when the request object is disposed. The UDP secret
is cleared after the secret handshake. Logs show only a SHA-256 diagnostic hash.

## Expected success log

Look for:

    Datagram   : 133 bytes
    Header     : 4B00010000 + 128-byte secret <suppressed>
    SECRET_RECEIVED (TLS 0x07): YES
    SUCCESS: Kerio UDP endpoint/NAT registration is confirmed.

If 0x07 is not observed, send the entire log. Do not send your VPN password.
