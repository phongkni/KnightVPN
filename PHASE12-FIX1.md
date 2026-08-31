# Phase 12 Fix 1 - resilient TLS control keepalive

## What the live log proved

The first Phase 12 session stayed data-plane healthy but the first TLS
Q_KEEPALIVE did not receive R_KEEPALIVE inside the old 6-second blocking wait.
KnightVPN therefore disconnected at about 66 seconds and auto-reconnect brought
the tunnel back. The second session then ran for several minutes with normal
keepalive replies.

This indicates the reconnect supervisor works, but one missing/delayed control
keepalive was too aggressive a reason to recycle an otherwise healthy tunnel.

## Fixes

1. `KerioTlsConnection.Receive()` now retains partial Kerio frame bytes across
   socket/SslStream read timeouts. A timeout cannot silently throw away an
   already-consumed partial header or payload.
2. TLS Q_KEEPALIVE is still sent every 60 seconds, but a missing reply is a soft
   miss. KnightVPN requires 3 consecutive misses before declaring the control
   channel unhealthy.
3. The reply wait is increased from 6 to 12 seconds.
4. A later R_KEEPALIVE clears the consecutive-miss counter and records recovery.
5. EOF, non-timeout IO errors, Kerio ERR, and fatal re-key errors remain hard
   failures.
6. The session RESULT now reflects the actual termination reason instead of
   retaining the earlier "connected" message after an abnormal stop.

## New diagnostics

    TLS keepalive TX/RX: ...
    TLS KA soft misses : ...
    TLS KA max misses  : .../3 consecutive
    TLS KA recovered   : ...

A healthy long run can legitimately show one soft miss if a later reply arrives
or later keepalives succeed. The important condition is that consecutive misses
do not reach 3 and the data-path watchdog remains healthy.

## Re-key test

The previous log did not cross the production 32 MiB threshold (the active
cipher counters were only about 0.2 MiB). To validate automatic production
re-key, transfer at least 40-50 MiB through the VPN and leave the tunnel online
until the next 30-second re-key check.
