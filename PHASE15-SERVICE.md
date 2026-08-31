# KnightVPN Phase 15 - Windows Service production architecture

Phase 15 keeps the proven Kerio :4090 protocol/data-plane from Phase 14 Fix 3 and moves the privileged VPN engine out of the WinForms UI into `KnightVPN.Service`.

## Main behavior changes

- `KnightVPN.Client.exe` runs with `asInvoker`; it no longer requests Administrator elevation.
- `KnightVPN.Service.exe` runs as the Windows service `KnightVPNService` under LocalSystem and owns Wintun, routes, DNS, Kerio TLS/UDP, keepalives, authorization watchdog, re-key and server failover.
- Client and service communicate only through the local named pipe `KnightVPN.Service.v1`.
- The pipe has an ACL for LocalSystem, Administrators and authenticated local users. The service records the Windows SID that starts a tunnel and rejects Disconnect/ClearLog control from another user SID while that tunnel is active.
- The password is transferred to the service only for Connect, over the local pipe, and is never written to service logs. Existing saved-password behavior remains DPAPI CurrentUser in the GUI profile store.
- Closing the main window with the X button hides the window to the system tray. The VPN stays active in the Windows service. Use Tray > Exit to explicitly disconnect and quit the GUI.
- Start with Windows is now a normal HKCU Run entry instead of a highest-privilege scheduled task. Old Phase 14 startup tasks are migrated/removed best-effort.

## Source-build test workflow

1. Run `Prepare-Wintun.cmd`.
2. Build `Release | Any CPU` in VS2019. Four projects should build: Protocol, Probe, Service, Client.
3. Run `Install-Service.cmd` **as Administrator** once after a successful Release build.
4. Start `src\KnightVPN.Client\bin\Release\KnightVPN.Client.exe` normally. It should not show a UAC prompt.
5. Connect and verify normal VPN traffic, routes, DNS, re-key, authorization watchdog and multi-server failover.
6. Click the main window X. The window should disappear from the taskbar but the tray icon and VPN connection should remain.
7. Double-click the tray icon to reopen the UI. It should attach to the already-running service tunnel.
8. Use Tray > Exit to disconnect the service tunnel and terminate the GUI.

## Installer

`Build-Installer.cmd` builds `KnightVPN-Setup-0.15.0.exe`. The installer requires elevation because it installs/updates the Windows service, but the installed GUI runs as the original non-elevated user.

## Phase 15 scope

This phase deliberately does not move the per-user profile/password file into LocalSystem storage. Persistent connection survives closing/reopening the GUI because the service owns the live tunnel, but after a full Windows service restart the GUI must run and submit the saved DPAPI CurrentUser credential again. A future phase can add a service credential vault if boot-before-logon VPN is required.
