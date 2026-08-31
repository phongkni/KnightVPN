# Phase 12 Fix 2 - immediate ROUTES + universal Any CPU build

## 1. Immediate internal-network availability

Phase 12 Fix 1 could report Connected before the Kerio `ROUTES (0x13)` frame had been consumed. The control thread normally did not call TLS `Receive()` until a keepalive or re-key exchange, so a server-pushed ROUTES frame could wait tens of seconds in the TLS stream.

Fix 2 changes the control path in three places:

1. after `SECRET_RECEIVED`, briefly drain the initial TLS control burst and capture ROUTES before Wintun creation when possible;
2. continuously poll/process server-pushed TLS control frames while the tunnel is online;
3. do not report the tunnel as fully Connected until the initial ROUTES frame has been applied (or the bounded route-sync wait expires).

This means a host such as `ks01` behind a Kerio-supplied route should be reachable as soon as the UI reports Connected.

New diagnostics:

- `Initial route sync`
- `pre-adapter`
- `capture=... ms`
- `ready-wait=... ms`

## 2. One Any CPU package

The x86/x64/ARM64-Emulated solution configurations were removed. There is now only:

- Debug | Any CPU
- Release | Any CPU

The executable sets `Prefer32Bit=true`. Therefore one managed binary runs as x86 on x86 Windows, under WoW64 on x64 Windows, and under Windows x86 emulation on ARM64 Windows.

Only the official x86 `wintun.dll` is copied beside the executable. This is intentional for the universal package.
