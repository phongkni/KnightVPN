# Phase 14 Fix 1 - Windows identity, realtime server disconnects, reconnect, notifications and icon

This hotfix keeps the validated Kerio data plane (AES-GCM/Wintun/ROUTES/DNS/re-key)
and addresses production behavior observed against Kerio Control 9.6.1.

## Fixes

1. **Kerio VPN Clients now sees the client as Windows**
   - Q_IPCONFIG still advertises compatibility version `9.6.1 build 9306`.
   - Platform family changed from the Linux identity used during reverse engineering
     to Windows family `1` and the platform text is now `Windows`.

2. **Realtime Kerio control-channel reader**
   - After the one-time initial ROUTES capture, one dedicated TLS reader blocks on
     `SslStream.Read()` with no short polling timeouts.
   - Server `ERR`, TCP/TLS close, pushed ROUTES, Q_KEEPALIVE and R_KEYCHANGE are
     processed immediately.
   - Keepalive and re-key schedulers only write and wait on events from the single
     reader, so there are never two concurrent TLS readers.
   - This is intended to make an administrator kick / VPN-right revocation tear
     down Wintun/routes/DNS promptly instead of leaving a black-hole route until
     the next 60-second keepalive.

3. **Persistent Auto Reconnect after a previously valid session**
   - A wrong password on the first manual connection still stops without looping.
   - Once a profile has had a real connected session, later PASSWORD rejection is
     treated as potentially temporary authorization loss. Auto reconnect remains
     active with the normal backoff, so restoring the VPN right reconnects without
     pressing Connect again.

4. **Reliable balloon messages on Windows 10/11**
   - Legacy `NotifyIcon.ShowBalloonTip` can be silently suppressed for elevated
     desktop apps. KnightVPN now renders a no-activation Kerio-style popup next to
     the notification area, with the shell balloon retained only as fallback.

5. **Application icon**
   - `KnightVPN.ico` is embedded in the EXE and used by the main window, tray icon,
     dialogs, installer and shortcuts.

## Test plan

- Connect and verify Kerio Control `Status > VPN Clients` reports **Windows**, not Linux.
- Confirm internal hosts are reachable immediately after CONNECTED.
- With VPN active, remove **Users can connect using VPN** for the test user and
  confirm KnightVPN detects the server-side close/error promptly and removes routes.
- Keep Auto reconnect enabled. While the right is still disabled, authentication
  may be rejected and retries should continue. Restore the right and confirm the
  same client reconnects automatically.
- From Kerio `VPN Clients`, disconnect the session and confirm the client tears down
  immediately instead of black-holing internal/admin routes until the next keepalive.
- Verify Connect / Disconnect / Reconnecting notifications appear near the system tray.
- Verify the KnightVPN shield/K icon appears on the EXE, taskbar, tray and installer.

Key new diagnostics:

    Client identity    : ... / Windows
    TLS control reader : ACTIVE / realtime server events
    TLS control frames : <count>
    Server disconnect  : YES|NO
    Server ERR payload : <hex when present>
    Auth replies       : USER=0x.., PASS=0x..
