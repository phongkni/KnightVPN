# KnightVPN Phase 15

KnightVPN is a VS2019 / C# / .NET Framework 4.7.2 Kerio Control VPN client implementation using the proven Kerio :4090 protocol core developed through Phases 1-14.

## Phase 15 production architecture

Phase 15 separates the UI from privileged networking:

```
KnightVPN.Client.exe (standard user)
        |
        | local ACL-protected named pipe
        v
KnightVPN.Service.exe (LocalSystem)
        |
        +-- Kerio TLS :4090 authentication/control
        +-- Kerio encrypted UDP :4090 data
        +-- AES-128-GCM + re-key
        +-- authorization watchdog
        +-- multi-server failover
        +-- Wintun
        +-- Kerio ROUTES
        +-- Kerio DNS
```

The main-window X button now minimizes KnightVPN to the notification area. The VPN service continues running. Tray > Exit is the explicit quit/disconnect action.

The existing production behavior remains: exact Windows OS identity, authorization revocation detection, multiple semicolon-separated Kerio servers, interface-scoped DNS, split routes, automatic Kerio re-key, health watchdog, persistent reconnect, profiles, DPAPI CurrentUser password storage, language settings and optional notifications.

See `BUILD-VS2019.md` and `PHASE15-SERVICE.md` for build/install/test steps.
