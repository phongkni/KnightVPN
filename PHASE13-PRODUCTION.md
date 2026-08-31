# Phase 13 - Production client shell

Phase 13 intentionally keeps the proven Phase 12 Fix 4 Kerio :4090 protocol
core unchanged and moves the Windows client toward day-to-day use.

## New user-facing features

- Product-style `KnightVPN Client` window instead of a phase-test title.
- A separate **KnightVPN Client Settings** dialog modeled after the Kerio
  Control VPN Client settings window:
  - Preferred Language: Automatic / English / Tiếng Việt
  - Enable balloon messages
- UI language can be changed without restarting the application.
- `Automatic` follows Windows UI culture (`vi` selects Vietnamese; other
  cultures currently fall back to English).
- System tray icon with:
  - Open KnightVPN
  - Connect
  - Disconnect
  - Settings
  - Exit
- Minimize-to-tray behavior.
- Optional Windows balloon notifications for connected, disconnected,
  reconnecting, and minimized states.
- **Persistent connection** option:
  - uses the existing automatic reconnect supervisor while the application is
    running;
  - when Save password is enabled and certificate pinning is configured, the
    client auto-connects after application startup.
- Status indicator dot: gray / orange / green / red.

## Password storage

The existing DPAPI storage is retained. When **Save password** is enabled,
KnightVPN stores only a DPAPI `CurrentUser` protected blob in:

    %APPDATA%\KnightVPN\profile.xml

Phase 13 profile format version is `2`. Existing Phase 12 profile files are
loaded and upgraded automatically when saved.

## Universal build

Phase 13 remains a single `Any CPU` / `Prefer 32-bit` client package. The same
output is intended for:

- Windows x86
- Windows x64 through WoW64
- Windows ARM64 through Windows x86 emulation

The x86 Wintun userspace DLL remains the side-by-side DLL copied to the client
output folder.

## Protocol baseline

The following Phase 12 Fix 4 behavior is deliberately retained:

- immediate pre-adapter ROUTES capture and application;
- split tunnel routing;
- interface-scoped Kerio DNS;
- AES-128-GCM data channel;
- per-cipher replay windows;
- Kerio automatic re-key policy;
- UDP and TLS keepalives;
- health watchdog;
- automatic reconnect;
- clean DNS/routes/Wintun removal on disconnect.

Phase 13 does not introduce a new Kerio wire-protocol experiment.
