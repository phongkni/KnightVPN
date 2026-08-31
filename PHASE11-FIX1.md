# Phase 11 Fix 1 - per-cipher replay windows after Kerio re-key

## Why this fix exists

Live Phase 11 testing showed that Q_KEYCHANGE/R_KEYCHANGE succeeded and both
outbound and inbound DATA switched to cipher slot 1 with zero AES-GCM failures,
but the immediate post-rekey health ping timed out. The session summary also
showed exactly 20 replay/old-sequence drops.

That pattern is consistent with Kerio restarting (or otherwise independently
scoping) inbound DATA sequence numbering for the newly installed cipher
generation. Phase 11 originally used one replay window for the whole UDP
session, so valid low sequence numbers on slot 1 could be rejected as old
relative to the previous slot-0 high-water mark.

## Fix

- Keep a separate 64-packet replay/out-of-order window for every cipher slot.
- Reset the new slot's window when a replacement AES key is installed, before
  Q_KEYCHANGE is sent.
- Keep the old slot/window alive during the transition so late in-flight old-key
  packets can still be authenticated and replay-checked correctly.
- Do not reset the outbound session sequence; the live server already accepted
  continued outbound numbering after the slot transition.

## New diagnostics

The session summary now includes:

    Re-key replay reset: YES
    New-slot first RX  : <sequence>
    New-slot accepted  : <count>
    New-slot replay drop: <count>

The expected live result is that the first slot-1 sequence may be small (often
near 1), it is accepted, the post-rekey health ping succeeds, and new-slot replay
drops stay at zero.
