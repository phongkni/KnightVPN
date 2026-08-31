# Phase 10 - Kerio DNS on Wintun

## Why R_IPCONFIG says DNS = 127.0.0.1

The live Kerio server returns:

- VPN IPv4: `172.27.232.36`
- subnet mask: `255.255.255.0`
- DNS1: `127.0.0.1`
- DNS suffix: `knight.com.vn`

Disassembly of the official Kerio VPN Client 9.6.1 Linux binary shows that when either DNS field equals `127.0.0.1`, the client substitutes:

`(assigned VPN IP AND subnet mask) OR 0.0.0.1`

For the current assignment this is:

`172.27.232.0 + 1 = 172.27.232.1`

So `127.0.0.1` is treated as a Kerio protocol marker, not as the literal Windows/Linux loopback DNS server.

## Windows behavior in Phase 10

After Wintun is up, KnightVPN configures only the temporary interface:

- DNS server: effective Kerio DNS (for the current server: `172.27.232.1`)
- connection-specific DNS suffix: the suffix from R_IPCONFIG
- interface metric: 5

No machine-wide DNS search list or NRPT policy is changed. The adapter is deleted on Disconnect, so its DNS configuration disappears with it. A cleanup attempt is also made before adapter disposal.

## Optional DNS test

The GUI has a **DNS test name** field.

Use a known internal hostname, preferably a short name such as `fileserver` or an internal FQDN such as `fileserver.knight.com.vn`.

When supplied, KnightVPN performs two tests after the forwarding threads are running:

1. Direct UDP/53 A-record query to the effective Kerio DNS server. For a single-label name the Kerio DNS suffix is appended for this direct query.
2. Windows system resolver query using the name exactly as typed. A single-label name therefore tests the connection-specific suffix behavior.

The session summary reports both results without logging packet contents or credentials.

## Deliberate Phase 10 limits

- no default route/full tunnel
- no global NRPT rule
- no IPv6
- no automatic key re-key yet

If DNS configuration works but a Windows FQDN query races another physical adapter, a later phase can add an optional temporary NRPT rule scoped to the Kerio DNS suffix. Phase 10 intentionally avoids that global policy change until live behavior proves it is needed.
