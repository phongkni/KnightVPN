# Phase 14 Fix 3 - balloon default OFF and semicolon server failover

## Changes

1. **Balloon notifications are OFF by default** on a fresh profile/catalog. Existing users who explicitly enabled notifications keep their saved choice.
2. The **Server** field accepts multiple Kerio Control VPN gateways separated by `;`, for example:

       hcm-fw01.knight.com.vn;hcm-fw02.knight.com.vn

   The same username/password/profile settings are used for every entry.
3. On a transport/control/data-path failure KnightVPN immediately tries the next server in listed order. This one-pass failover works even when **Auto reconnect** is disabled. If every listed server fails, Auto reconnect (when enabled) repeats the list using the normal 2/5/10/20/30 second backoff.
4. Explicit authentication/policy denial is **not** treated as a gateway outage, so failover is not used to bypass a Kerio VPN permission decision.
5. Certificate pinning remains mandatory before credentials are sent. One fingerprint may be shared by all servers. When gateways use different certificates, enter fingerprints separated by `;` in the same order as the Server field.
6. **Probe TLS / VERSION** can probe every listed server. With an empty fingerprint field and Probe-only untrusted-certificate mode enabled, a successful probe of all servers fills one shared SHA-256 pin or an ordered semicolon-separated pin list automatically.

## Example

Server:

    hcm-fw01.knight.com.vn;hcm-fw02.knight.com.vn;hcm-fw03.knight.com.vn

Fingerprint when all gateways use the same certificate:

    <one SHA-256 fingerprint>

Fingerprint when certificates differ:

    <SHA256 for fw01>;<SHA256 for fw02>;<SHA256 for fw03>

## Expected failover log

    SERVER-SELECT: 1/2 -> hcm-fw01.knight.com.vn:4090
    ... connection interrupted ...
    SERVER-FAILOVER: hcm-fw01.knight.com.vn is unavailable/interrupted; trying hcm-fw02.knight.com.vn immediately.
    SERVER-SELECT: 2/2 -> hcm-fw02.knight.com.vn:4090
    --- CONNECTED ---

## Build

Visual Studio 2019, .NET Framework 4.7.2, `Release | Any CPU`.
