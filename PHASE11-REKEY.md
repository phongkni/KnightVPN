# Phase 11 - controlled Kerio Q_KEYCHANGE / R_KEYCHANGE validation

## Purpose

Validate the remaining cipher-rotation part of Kerio protocol v4 without
changing the already working routing/DNS/data path.

## Expected live sequence

    existing primary slot 0
        |
        | keep slot 0 active
        v
    generate AES-128-GCM key for slot 1
        |
        | add slot 1 as secondary
        v
    TLS Q_KEYCHANGE (0x08), payloadLen=21
        |
        v
    Kerio R_KEYCHANGE (0x09)
        |
        v
    promote slot 1 as primary
        |
        v
    normal Windows health ping over encrypted UDP DATA
        |
        v
    tunnel remains connected

A later re-key would toggle slot 1 back to slot 0. Phase 11 intentionally
performs only one validation exchange per session.

## Safety properties

- no AES key is logged;
- both old/new slot keys coexist during the transition;
- outbound sequence is not reset;
- inbound DATA selects its key from the cipher-slot byte in the UDP header;
- inbound replay/out-of-order state is maintained independently per cipher slot;
- when a slot receives a replacement key, its replay window is reset before Q_KEYCHANGE is sent;
- unknown cipher slots are dropped and counted;
- R_KEYCHANGE is required before outbound primary-slot promotion;
- if R_KEYCHANGE times out or Kerio returns ERR, the test disconnects safely;
- unexpected server Q_KEYCHANGE also disconnects safely;
- no default route, global NRPT, or IPv6 is introduced.

## Recommended test

1. Build `Release | x64`.
2. Keep **Validate re-key once after connect** checked.
3. Connect and leave the tunnel online for at least 45-60 seconds.
4. Use normal internal traffic (ping, SMB, HTTP/RDP if desired).
5. Disconnect and copy the full session summary.

The key lines to inspect are:

    Re-key requested    : YES
    Q_KEYCHANGE sent    : 1
    R_KEYCHANGE received: 1
    Re-key cipher slots : 0 -> 1
    Re-key completed    : YES
    Post-rekey health   : SUCCESS
    Last TX/RX cipher   : 1/1   (RX can briefly show the old slot during transition)
    Unknown cipher drop : 0
    UDP decrypt fail    : 0

If Q/R_KEYCHANGE succeeds but the post-rekey health ping fails, keep the entire
log; that distinguishes control-plane success from data-plane promotion issues.
