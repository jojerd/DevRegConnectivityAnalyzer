# Device Registration Connectivity Analyzer

Windows PowerShell script to analyze network connectivity from either Entra AD joined or Hybrid Entra AD joined devices to Entra. This is useful in determining if certain IPs are getting blocked while others are allowed through resulting in the troublesome intermittent device registration / authentication issues.

# Requirements

Administrative privileges during script execution. 

# Script Execution

Open a PowerShell Window as an Administrator and browse to the location where both scripts in this repository are saved and execute it like the example below:

.\DevRegConnectAnalyzer.ps1

The ServiceDevRegConAnalyzer.ps1 script will be called by this script to run under the SYSTEM context to provide connectivity details for the System account.

If closed ports are encounted, the script will log them to the screen as well as to the log file to easily provide you a list of IP addresses and the hostname they are associated with that were unreachable over port 443.

# Cross-Device Passkey (caBLE) Endpoint

Starting in v1.11 the analyzer also tests connectivity to `cable.ua5v.com` over TCP 443. This endpoint is the caBLE / FIDO2 hybrid transport tunnel service used by Android devices when signing in with a cross-device passkey (QR-code / "Use a device nearby" flow).

If `cable.ua5v.com` is blocked by a firewall, proxy, or broken by SSL/TLS inspection, the script will flag it in the failed-endpoints summary with a caveat. When that endpoint is unreachable, cross-device passkey authentication initiated from an Android phone against a Windows / web sign-in will fail. To remediate, allow outbound HTTPS to `cable.ua5v.com` and bypass SSL/TLS inspection for it.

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

![image](https://github.com/user-attachments/assets/425ad6e1-a1de-4f47-8a34-a3d7abae2ae9)