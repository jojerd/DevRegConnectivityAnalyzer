# Device Registration Connectivity Analyzer

Windows PowerShell script to analyze network connectivity from either Entra AD joined or Hybrid Entra AD joined devices to Entra. This is useful in determining if certain IPs are getting blocked while others are allowed through resulting in the troublesome intermittent device registration / authentication issues.

# Requirements

Administrative privileges during script execution. 

# Script Execution

Open a PowerShell Window as an Administrator and browse to the location where both scripts in this repository are saved and execute it like the example below:

.\DevRegConnectAnalyzer.ps1

The ServiceDevRegConAnalyzer.ps1 script will be called by this script to run under the SYSTEM context to provide connectivity details for the System account.

If closed ports are encounted, the script will log them to the screen as well as to the log file to easily provide you a list of IP addresses and the hostname they are associated with that were unreachable over port 443.

# Cross-Device Passkey (caBLE) Endpoints

Starting in v1.11 (Android) and v1.14 (iOS), the analyzer also tests connectivity over TCP 443 to the cross-device passkey (caBLE / FIDO2 hybrid transport) endpoints required for QR-code / "Use a device nearby" registration and authentication flows:

| Platform | Endpoints |
| --- | --- |
| Android | `cable.ua5v.com` |
| iOS | `cable.auth.com`, `app-site-association.cdn-apple.com`, `app-site-association.networking.apple` |

If any of these endpoints are blocked by a firewall, proxy, or broken by SSL/TLS inspection, the script flags them in the failed-endpoints summary with a platform-specific caveat. To remediate, allow outbound HTTPS to these endpoints and exclude them from network proxies and SSL/TLS inspection.

# End-of-Run Summary Report

Starting in v1.12 the analyzer prints a consolidated summary once all testing has finished, so the results can be reviewed without reading through the entire log. The same summary is written to the log file (and therefore into the collected log archive). It contains:

- **Overall results** - hostnames resolved, DNS failures, host/IP pairs tested, connection timeouts, refused connections, TLS handshake counts, and TLS inspection counts.
- **Successful connections** - hostname, IP address, port, TLS versions negotiated, cipher, certificate common name, issuing CA, expiration date, and whether inspection was detected.
- **Certificates presented** - subject, issuer, key size, signature algorithm, validity, and thumbprint per hostname.
- **Connection failures** - hostname, IP address, port, whether the connection timed out or was refused, how long it took, and the underlying detail.
- **TLS handshake failures** - protocol, error category, and reason. Each row is marked `CRITICAL` only when no TLS version succeeded for that host/IP; a failure on one version while another succeeded is marked informational.
- **TLS/SSL inspection findings** - hostnames whose certificate chain indicates interception, including the issuing CA.
- **DNS resolution failures** and a final **endpoints requiring attention** list.

The summary covers the user-context run. The SYSTEM-context run produces the same summary in `SYSTEM-DevRegConAnalyzer.log`, so the two contexts can be compared side by side — differences between them usually point to proxy, certificate store, or network policy variations that only affect one context.

# Federated Tenants (AD FS)

When Home Realm Discovery reports the tenant as federated, the identity provider's hostname is added to the tested endpoint list and receives the same DNS, TCP, TLS, and certificate treatment as every other endpoint.

If the identity provider is **AD FS** (detected from the `/adfs/` path layout in the `AuthURL`), the analyzer additionally probes the specific endpoints that federated sign-in and device registration depend on:

| Path | Purpose |
| --- | --- |
| `/adfs/probe` | Proxy / load balancer health probe |
| `/FederationMetadata/2007-06/FederationMetadata.xml` | Federation metadata |
| `/adfs/ls/?wa=wsignin1.0` | Passive WS-Federation sign-in |
| `/adfs/services/trust/13/usernamemixed` | WS-Trust username/password |
| `/adfs/services/trust/13/windowstransport` | WS-Trust Windows Integrated authentication |

This matters because a successful TLS handshake to the AD FS host does not prove the individual endpoints are published — a server can complete a handshake while returning 404 for the endpoints that authentication actually uses.

Results are interpreted rather than reported as raw status codes. The SOAP endpoints reject a plain `GET`, so `400`, `405`, `415`, and `500` all mean *published and healthy*; `windowstransport` answering `401` is likewise expected, because the challenge itself proves the endpoint is published. A `404` means the endpoint is not published, which is normal for `windowstransport` behind a Web Application Proxy but a problem internally. No credentials are ever sent to the identity provider.

If the tenant is federated to a **third-party** identity provider (Okta, PingFederate, and similar), path probing is skipped because the endpoint layout differs per vendor. The federation host is still fully tested for DNS, TCP, TLS, and certificate issues.

The same AD FS probes are repeated under the **SYSTEM context**. The main script hands the federation details to the component script through `FederationInfo.json` (written next to `IPs.json`), which lets the machine account be tested against the same endpoints. This matters because an authenticated proxy that works for a signed-in user frequently rejects the machine account with an HTTP 407 — a failure that breaks device registration while leaving user sign-in working. That case is called out explicitly in the SYSTEM summary.

![image](https://github.com/user-attachments/assets/425ad6e1-a1de-4f47-8a34-a3d7abae2ae9)