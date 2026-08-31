# Phase 14 validation checklist

1. Build `Release | Any CPU`; expect 3 succeeded / 0 failed / 0 skipped.
2. First launch after Phase 13:
   - the previous profile should appear as the selected Connection;
   - `profiles.xml` should be created under `%APPDATA%\KnightVPN`;
   - saved password should still decrypt for the same Windows user.
3. Connection profiles:
   - New, Rename and Delete work while disconnected;
   - switching profiles changes server/username/fingerprint/options;
   - profile controls are disabled while the tunnel is active.
4. VPN regression:
   - Connect and access an internal host immediately;
   - routes and DNS must be ready before CONNECTED;
   - decrypt/replay failures stay at zero;
   - disconnect cleans routes/DNS/Wintun.
5. Settings:
   - language and balloon settings persist;
   - enabling Start with Windows creates a Task Scheduler entry named
     `KnightVPN Client Startup - <current-user-SID>`;
   - Start minimized adds `--tray` to the scheduled startup command.
6. Persistent connection:
   - with Save password + Persistent connection, logon startup should connect
     the selected profile automatically.
7. Diagnostics/About:
   - Diagnostics can refresh/copy/save the log;
   - About reports version 0.14.3.0 and the expected architecture.
8. Installer (optional): install Inno Setup 6 and run `Build-Installer.cmd`.

## Phase 14 Fix 2 server-control tests

After normal connectivity is confirmed:

1. Check Kerio **Status > VPN Clients** and verify Operating System shows the native Windows version and architecture, for example `Windows 11 x64`.
2. With the VPN connected, uncheck the user's **Users can connect using VPN** right.
   Kerio may leave an already-established session alive, so Phase 14 Fix 2 uses a
   separate authorization probe every 15 seconds. A fresh PASSWORD rejection must
   stop the established tunnel and remove routes/DNS/Wintun.
3. Leave Auto reconnect/Persistent connection enabled. Authentication may be
   rejected while the right is disabled; KnightVPN should continue retrying after
   this profile has previously had a successful session. Re-enable the right and
   verify automatic connection recovery.
4. From Kerio VPN Clients, click Disconnect. Verify KnightVPN detects it promptly,
   cleans the routes and begins the configured reconnect backoff.
5. Verify Connect, Reconnecting and Disconnected notifications appear near the
   notification area when **Enable balloon messages** is enabled.
6. Confirm the KnightVPN icon appears in Explorer, taskbar, tray and installer.

Useful diagnostics:

    Client identity    : ... / Windows 11 x64
    Auth watchdog      : ... checks / ... allowed / ... denied / ... indeterminate
    VPN permission lost: YES/NO
    TLS control reader : ACTIVE / realtime server events
    TLS control frames : ...
    Server disconnect  : YES
    Server ERR payload : ... (if Kerio sends ERR)
    Auth replies       : USER=0x.., PASS=0x..


## Phase 14 Fix 3 multi-server failover tests

1. Fresh settings/profile: **Enable balloon messages** should be unchecked.
2. Configure Server as `server1;server2` and use one shared certificate pin when both gateways use the same certificate.
3. If certificates differ, clear Fingerprint, enable the Probe-only untrusted option, and run **Probe TLS / VERSION**. When both probes succeed KnightVPN should fill `pin1;pin2`.
4. Connect with server1 online. Verify `SERVER-SELECT: 1/2`.
5. Interrupt server1. KnightVPN should log `SERVER-FAILOVER` and attempt server2 immediately.
6. Bring server1 back and interrupt server2. KnightVPN should rotate to server1.
7. With Auto reconnect disabled, KnightVPN should still try every listed server once; it should stop only after the whole list has failed.
8. With Auto reconnect enabled, after the whole list fails KnightVPN should retry the list with the normal 2/5/10/20/30 second backoff.
9. Explicit VPN permission revocation must not be bypassed by server failover; the authorization watchdog should disconnect and use the existing authorization reconnect behavior.
