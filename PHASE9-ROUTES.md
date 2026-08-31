# KnightVPN Phase 9 - Kerio ROUTES

Phase 9 extends the proven Phase 8 persistent Kerio :4090 tunnel by applying the explicit IPv4 networks delivered in Kerio control message `ROUTES (0x13)` to the temporary Wintun adapter.

## Safety limits

- `0.0.0.0/0` is deliberately ignored in Phase 9.
- No DNS changes.
- No IPv6.
- No persistent Windows routes: routes are created with `store=active` and are removed on Disconnect.
- Routes containing the public Kerio server endpoint are skipped to prevent routing the control connection into its own tunnel.
- Routes that overlap an already-connected Windows subnet are skipped in this phase.
- Kerio re-key is still observed but not performed; the tunnel stops safely if re-key is requested.

## Test

1. Run `Prepare-Wintun.cmd`.
2. Open `KnightVPN-4090-VS2019.sln` in Visual Studio 2019.
3. Build `Release | x64` first.
4. Run as Administrator and click Connect.
5. The Connected block shows the number of Kerio routes applied/skipped/failed.
6. Test a known internal host by IPv4 address. You may also enter a routed internal IPv4 address in Health target before connecting.
7. Disconnect and copy the full session log.

The final log prints ROUTES flags, declared count, each route/prefix, whether it was applied/skipped/failed, and confirms route cleanup.
