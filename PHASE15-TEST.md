# Phase 15 test checklist

1. Build `Release | Any CPU`: expect 4 succeeded, 0 failed, 0 skipped.
2. Run `Install-Service.cmd` as Administrator. Check `services.msc`: **KnightVPN Service** = Running, Startup Type = Automatic.
3. Run `KnightVPN.Client.exe` normally. There should be no UAC prompt.
4. Connect. Confirm existing Phase 14 behavior: Kerio OS identity, ROUTES, DNS, authorization watchdog, multi-server failover, re-key and traffic.
5. Click the main window X while connected. Expected: window disappears from taskbar; tray icon remains; Kerio VPN session remains connected.
6. Double-click the tray icon. Expected: GUI reopens and attaches to the same service-owned tunnel; ConnectedSeconds should continue rather than restart.
7. Test server failover while the GUI is hidden. Reopen the tray UI and inspect the service log.
8. Remove the user's Kerio VPN permission. The service-side authorization watchdog should disconnect/retry exactly as Phase 14 Fix 3 did.
9. Use Tray > Exit. Expected: explicit service Disconnect, routes/DNS/Wintun cleanup, then GUI exits.
10. Optional: build `KnightVPN-Setup-0.15.0.exe`, install, reboot/login, and test Start with Windows. The GUI startup is per-user/non-elevated; the service starts automatically under LocalSystem.
