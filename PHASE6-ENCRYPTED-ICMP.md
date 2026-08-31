# KnightVPN Phase 6 - Encrypted UDP DATA / ICMP probe

Target: Visual Studio 2019 + C# + .NET Framework 4.7.2.

Phase 6 keeps every confirmed step from Phases 0-5, then sends exactly one
synthetic IPv4 ICMP Echo Request through the Kerio UDP DATA channel.

## Recovered protocol-v4 transmit layout

The official Kerio 9.6.1 Linux client uses a TAP-style Ethernet path internally,
but its AES routine intentionally skips the first 12 Ethernet bytes (destination
and source MAC addresses). Therefore the AES-GCM plaintext on the UDP wire is:

    EtherType (2 bytes, 0x0800 for IPv4)
    IPv4 packet
    packet sequence (4 bytes, big endian)
    Kerio one's-complement checksum (2 bytes, little endian on x86/x64)

The UDP DATA datagram is:

    4B 00 00 <cipher-slot>
    IV  (12 bytes)
    TAG (16 bytes)
    AES-128-GCM ciphertext

No AAD is used.

The initial packet sequence used by this diagnostic is 1. The cipher slot is the
slot accepted in Q_IPCONFIG (currently 0 for the 9.6.1 compatibility request).

## Probe target

The GUI has an optional `Probe target` field.

- Leave it blank to choose the first usable host in the VPN subnet.
- For the live example 172.27.232.36/255.255.255.0, auto target is
  172.27.232.1.
- A manual target must be a usable IPv4 host in the same assigned VPN subnet.
- The assigned VPN IP, network address and broadcast address are rejected.

If auto target does not answer ICMP, use a known reachable same-subnet IP before
changing any crypto assumption.

## Safety

Phase 6:

- does not create a virtual network adapter;
- does not change Windows routes or DNS;
- does not scan the subnet;
- does not forward user traffic;
- sends exactly one synthetic encrypted ICMP Echo Request;
- keeps password, AES key, UDP secret, IV, tag, ciphertext and decrypted payload
  out of the log.

## Interpretation

Best result:

    Matching ICMP Echo Reply: YES

This confirms the outbound Kerio DATA format, sequence, checksum and AES-GCM,
and also validates inbound AES-GCM decryption end-to-end.

If DATA decrypts but there is no matching Echo Reply, the encrypted data channel
is still substantially validated; the target may simply not answer ICMP.

If no DATA arrives, the result is intentionally reported as INCONCLUSIVE rather
than failure. Retry with a known reachable same-subnet host.
