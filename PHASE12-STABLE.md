# Phase 12 - stable client core

Phase 12 is the first productization pass after the Kerio 4090 protocol path was
validated end-to-end through TLS authentication, Q/R_IPCONFIG, UDP registration,
AES-128-GCM DATA, Wintun, ROUTES, DNS and Q/R_KEYCHANGE.

## Production re-key policy

Additional inspection of the official Kerio Control VPN Client 9.6.1 Linux
binary shows that the client checks the active cipher traffic counters every
30 seconds. If either direction exceeds `0x02000000` bytes (32 MiB), it starts a
cipher change. After each check it schedules the next check approximately
30 seconds later.

Phase 12 implements the same policy:

- separate byte counters for cipher slot 0 and slot 1;
- check every 30 seconds;
- trigger when TX or RX for the active generation reaches 32 MiB;
- install the alternate slot as secondary;
- reset only the reused slot's replay window and byte counters;
- send Q_KEYCHANGE;
- promote only after R_KEYCHANGE;
- retain the old slot during transition;
- do not reset the outbound DATA sequence counter;
- perform a post-re-key Windows health ping.

The Phase 11 controlled 15-second test re-key is no longer the normal behavior.
To force a production re-key test, transfer more than 32 MiB through the VPN and
leave the connection up until the next 30-second policy check.

## Auto reconnect

The WinForms client can automatically reconnect after unexpected tunnel loss.
Backoff is 2, 5, 10, 20, then 30 seconds. Manual Disconnect never reconnects.
Authentication/protocol/certificate-policy failures are treated as configuration
errors instead of retry loops.

The tunnel also performs a 30-second Windows-stack health check. Three
consecutive failures end the current session so the supervisor can reconnect.

## Secure profile

The current server, username, fingerprint, health target, DNS test name and
stability options are stored under:

    %APPDATA%\KnightVPN\profile.xml

If **Save password** is checked, the password is protected with Windows DPAPI
`CurrentUser` scope. Plaintext password is never written to the profile or log.
The protected value is tied to the Windows user account that saved it.

## Architecture - Fix 2 universal build

Fix 2 removes the separate x86/x64/ARM64-Emulated solution configurations.
There is one `Release | Any CPU` build with `Prefer 32-bit = true`.

The same package therefore runs as:

- x86 on 32-bit Windows;
- x86 under WoW64 on x64 Windows;
- x86 under Windows emulation on ARM64 Windows.

The package uses the official x86 Wintun userspace DLL. This is intentional for
the single-binary compatibility model.

Phase 12 does not add a default route, global NRPT policy or IPv6.


## Phase 12 Fix 1 control-plane resilience

A live Phase 12 test showed one transient Q_KEEPALIVE without a matching
R_KEEPALIVE inside the original 6-second wait. The tunnel data path was healthy
and auto-reconnect immediately recovered, so a single missing control keepalive
is now treated as a soft miss rather than an immediate tunnel failure.

Fix 1 also preserves partially-read Kerio control frames across .NET Framework
`SslStream`/socket read timeouts. This prevents a timeout after a partial header
or payload from discarding bytes and desynchronizing the next control frame.

The policy is now:

- Q_KEEPALIVE remains every 60 seconds;
- each reply wait is up to 12 seconds;
- one or two missed replies are recorded but do not disconnect;
- any later R_KEEPALIVE resets the consecutive-miss counter;
- three consecutive misses request reconnect;
- EOF/socket failures still terminate immediately;
- the 30-second data-path watchdog remains independent.


## Phase 12 Fix 2 immediate ROUTES

Fix 1 could leave a server-pushed ROUTES frame unread until the next control
keepalive/re-key receive window. With a 60-second keepalive interval, Windows
could show the VPN as Connected while routed internal hosts were still
unreachable. Fix 2 drains the initial post-registration control burst, polls
server-pushed control frames continuously, and waits for the initial route set
to be applied before reporting the tunnel fully Connected.
