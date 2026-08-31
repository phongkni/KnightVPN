# KnightVPN Phase 8 - Persistent Kerio :4090 subnet tunnel

Phase 8 builds directly on the successful Phase 7 Fix 1 Windows-stack test.

## What changed

- `Connect` now keeps the Kerio VPN session online until `Disconnect` is clicked.
- Wintun stays active for the whole session.
- Normal IPv4 traffic whose source is the assigned Kerio VPN IP and whose destination is inside the assigned VPN subnet is forwarded through Kerio UDP DATA.
- UDP keepalive is sent every 4 seconds.
- Kerio TLS `Q_KEEPALIVE (0x0A)` is sent periodically; `R_KEEPALIVE (0x0B)` is counted.
- A 64-packet inbound replay/out-of-order window replaces the strict Phase 7 sequence check.
- The first Windows Ping remains only a health check; after connection, normal Windows applications can generate traffic.
- TLS connection setup now retries up to 5 times automatically.

## Deliberate Phase 8 limits

Phase 8 does **not** yet:

- install a default route;
- apply Kerio DNS (`127.0.0.1`) or DNS suffix;
- forward IPv6;
- apply Kerio `ROUTES` frames to Windows;
- implement Kerio cipher re-key (`Q_KEYCHANGE/R_KEYCHANGE`).

If a key-change frame is observed, Phase 8 disconnects deliberately instead of silently continuing with a stale key. The session summary will show `Re-key observed: YES`.

## Test

1. Run `Prepare-Wintun.cmd` once after extracting the source.
2. Build `Release | x64` in Visual Studio 2019.
3. Start `KnightVPN.Client.exe` as Administrator (manifest already requests elevation).
4. Verify the pinned certificate fingerprint.
5. Click `Connect` once.
6. Wait for `Connected - <VPN IP>`.
7. Leave it connected for at least 90 seconds so both UDP and TLS keepalives are exercised.
8. While connected, use normal Windows traffic to an IP inside the assigned VPN subnet, for example:
   - `ping 172.27.232.1`
   - an HTTP service by IP if one exists
   - SMB by IP if the destination is in the same assigned VPN subnet
9. Click `Disconnect`.
10. Send the complete Phase 8 session summary log.

Useful fields in the summary:

- `TLS attempts`
- `Connected seconds`
- `Wintun -> Kerio`
- `Kerio -> Wintun`
- `TX ICMP/TCP/UDP`
- `RX ICMP/TCP/UDP`
- `UDP decrypt fail`
- `TLS keepalive TX/RX`
- `ROUTES frames`
- `Re-key observed`
- `Termination`
