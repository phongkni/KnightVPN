# Phase 14 - Production profiles, startup and packaging

Phase 14 keeps the validated Phase 12 Fix 4 Kerio :4090 protocol core unchanged
and extends the Phase 13 Windows shell toward day-to-day deployment.

## New features

### Multiple connection profiles

The main window now has a **Connection** selector with:

- New...
- Rename...
- Delete

Each profile stores its own server, port, username, certificate fingerprint,
health target, DNS test name, Save password state, Auto reconnect, Automatic
re-key and Persistent connection state.

Saved passwords remain protected with Windows DPAPI `CurrentUser` and are never
written to the log.

Phase 14 stores the catalog in:

    %APPDATA%\KnightVPN\profiles.xml

The old Phase 13 `profile.xml` is imported automatically the first time Phase 14
runs. The legacy file is left untouched as a rollback aid.

### Start with Windows

The Settings dialog now includes:

- Start KnightVPN with Windows
- Start minimized to system tray

KnightVPN creates a per-user Windows Task Scheduler entry with `RunLevel=Highest`
so the existing administrator-required network setup can start at logon without
changing the protocol core. The startup command always includes `--autostart`; it adds `--tray` only when
**Start minimized to system tray** is enabled.

When the selected connection also has **Persistent connection** and a DPAPI-saved
password, it auto-connects after startup.

### Single instance

Only one KnightVPN Client instance is allowed per Windows user. This prevents two
processes from racing over Wintun, routes, DNS or the same Kerio VPN credentials.

### Diagnostics and About

- **Diagnostics...** opens the technical log in a separate resizable window and
  supports Refresh, Copy and Save log.
- **About...** displays client version, process/OS architecture, CLR version,
  Wintun driver status and the profiles file path.
- Both commands are also available from the system tray menu.

### Installer source

`installer\KnightVPN.iss` is an Inno Setup 6 script for a single Any CPU package.
`Build-Installer.cmd`:

1. builds `Release | Any CPU` using Visual Studio 2019;
2. finds Inno Setup 6;
3. produces `installer\output\KnightVPN-Setup-0.14.3.exe`.

The installer packages:

- KnightVPN.Client.exe
- KnightVPN.Protocol.dll
- wintun.dll
- application configuration

The same installed client remains `AnyCPU + Prefer32Bit=true`, using one package
for Windows x86, Windows x64 through WoW64 and Windows ARM64 through Windows x86
emulation.

## Protocol baseline retained

Phase 14 deliberately does not modify:

- TLS :4090 framing/authentication;
- Q/R_IPCONFIG;
- UDP secret registration;
- AES-128-GCM DATA;
- Wintun forwarding;
- immediate Kerio ROUTES capture/application;
- interface-scoped Kerio DNS;
- per-cipher replay windows;
- automatic 32 MiB re-key;
- keepalives, health watchdog and reconnect;
- clean route/DNS/Wintun removal.
