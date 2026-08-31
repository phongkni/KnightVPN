# Phase 14 Fix 2 - exact Windows OS identity and live VPN authorization revalidation

This revision keeps the validated Phase 12 Fix 4 data path and the Phase 14 Fix 1
realtime TLS reader unchanged, then addresses two server-integration gaps.

## 1. Kerio Operating System column

Q_IPCONFIG platform family remains Windows (`1`), but its zero-terminated platform
text is now generated from the native Windows OS rather than the KnightVPN process.
`RtlGetVersion` avoids .NET Framework compatibility-version lies and
`IsWow64Process2` reports the native architecture.

Examples:

    Windows 11 x64
    Windows 10 x64
    Windows 11 ARM64
    Windows Server 2022 x64

This is intentionally the native OS architecture even though the Any CPU /
Prefer32Bit KnightVPN process runs as x86 under WoW64 or Windows ARM emulation.

## 2. Removing VPN rights from an already-connected user

Live testing showed that Kerio can reject a new PASSWORD login after VPN rights are
removed while leaving an already-established tunnel active. There is no reliable
server-pushed control event to consume in that state.

Phase 14 Fix 2 therefore performs a permission revalidation every 15 seconds:

    established tunnel
          |
          +-- short secondary TLS connection
                VERSION
                USERNAME
                PASSWORD
                |
                +-- OK  -> close probe; keep tunnel
                |
                +-- ERR -> mark VPN authorization revoked
                           stop forwarding
                           clear DNS/routes/Wintun
                           return AuthenticationFailed
                           Auto Reconnect keeps retrying

The probe never sends Q_IPCONFIG, never requests a UDP secret, never creates a
Wintun adapter, and never creates a second data tunnel.

Transport/TLS failure of the probe is only `Indeterminate`; it does not tear down a
healthy established tunnel. Only an explicit Kerio authentication rejection does.

## Expected diagnostics

While rights are valid:

    Auth watchdog      : 4 checks / 4 allowed / 0 denied / 0 indeterminate
    Auth watchdog reply: USER=0x03, PASS=0x03
    VPN permission lost: NO

After the administrator removes VPN rights:

    Auth watchdog      : ... / ... allowed / 1 denied / ...
    Auth watchdog reply: USER=0x03, PASS=0x04
    VPN permission lost: YES
    Termination        : Kerio no longer authorizes this user for VPN login; disconnecting the established tunnel.

With Auto Reconnect/Persistent Connection enabled, KnightVPN then retries using the
normal 2/5/10/20/30-second backoff. Re-enable the right without pressing Connect;
the next successful retry should restore the VPN.
