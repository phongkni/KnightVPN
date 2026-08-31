# Phase 12 Fix 4 - startup ROUTES without short SslStream polling

## Live issue fixed

Phase 12 Fix 2/3 could connect, apply all 24 Kerio routes, pass DNS/health,
and then immediately terminate with:

    InvalidDataException: Unexpected Kerio frame magic 0x00; expected 0x4B.

The failure was introduced by the Fix 2 continuous 500 ms TLS control poll.
On .NET Framework 4.7.2, repeatedly changing the underlying socket receive
timeout while SslStream is decoding TLS records is not a safe way to poll an
otherwise blocking encrypted stream. A timeout can occur inside SslStream's
record processing, so preserving only the application-level Kerio header/payload
buffer is insufficient.

## Fix

- Initial Kerio ROUTES are still captured before Wintun is declared connected.
- Startup ROUTES synchronization uses a single bounded read window (up to 3 s),
  not repeated 50-200 ms timeout slices.
- The 500 ms background SslStream polling loop is removed.
- After startup, TLS reads occur only in the already proven keepalive/re-key wait
  paths; ROUTES encountered in those waits are still processed normally.
- Any CPU / Prefer 32-bit packaging is retained.

Expected startup:

    Kerio ROUTES applied: 24; skipped: 0; failed: 0.
    Initial route sync : READY; pre-adapter=YES; ...

The session should then remain online instead of immediately reconnecting with
false frame-magic errors.
