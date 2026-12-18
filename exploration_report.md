# Exploration Report — ENG-HTB-DARKNESS

- **Outcome:** exploration_done — all permitted phases drained (model surfaced no new reachable action); 25 opportunity(ies) left unpursued
- **Turns:** 26 · **Final phase:** done
- **Coverage (diagnostic):** 100% — _DIAGNOSTIC ONLY — an estimate of the surface explored, not a guarantee that the target is fully assessed._

## Discovered state
- Hosts: 2
- Services: 6
- Identities: 0
- Credentials: 0
- Accesses: 0
- Findings: 32

## Budget
- Actions: 23 / 200
- Exploit actions: 5 / 30
- Time: 19.633 / 180 min

## Findings

| Subject | Class | Severity | Detail |
|---|---|---|---|
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: dialects: |
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: 2.02 |
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: 2.10 |
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: 3.00 |
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: 3.02 |
| host:10.129.3.20 | nmap_smb_protocols | info | smb-protocols: 3.11 |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: 2.02: |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: Distributed File System |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: 2.10: |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: Leasing |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: Multi-credit operations |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: 3.00: |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: 3.02: |
| host:10.129.3.20 | nmap_smb2_capabilities | info | smb2-capabilities: 3.11: |
| host:10.129.3.20 | nmap_smb2_security_mode | info | smb2-security-mode: 2.02: |
| host:10.129.3.20 | nmap_smb2_security_mode | info | smb2-security-mode: Message signing enabled and required |
| service:10.129.3.20:80/tcp | service_fingerprint | info | service=Microsoft IIS httpd 10.0; os_hint=Windows; http-server-header=Microsoft-IIS/10.0; http-title=Darkness Security |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Content-Length: 24789 |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Content-Type: text/html |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Last-Modified: Wed, 25 Nov 2026 11:08:07 GMT |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Accept-Ranges: bytes |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: ETag: "bffef3fcd7cdd1:0" |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Server: Microsoft-IIS/10.0 |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Date: Fri, 18 Dec 2026 14:20:06 GMT |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: Connection: close |
| service:10.129.3.20:80/tcp | nmap_http_headers | info | http-headers: (Request type: HEAD) |
| service:10.129.3.20:80/tcp | nmap_http_title | info | http-title: Darkness Security |
| service:darkness.htb:80/tcp | web_endpoint | info | katana: http://10.129.3.20:80 (Status 200) |
| service:darkness.htb:80/tcp | wapiti_content_security_policy_configuration | low | Content Security Policy Configuration: CSP is not set for URL: http://10.129.3.20/ at / |
| service:darkness.htb:80/tcp | wapiti_clickjacking_protection | low | Clickjacking Protection: X-Frame-Options is not set at / |
| service:darkness.htb:80/tcp | wapiti_mime_type_confusion | low | MIME Type Confusion: X-Content-Type-Options is not set at / |
| service:darkness.htb:80/tcp | wapiti_unencrypted_channels | low | Unencrypted Channels: No HTTPS redirection for this host. All HTTP requests are served in clear text. at / |

## Impact
_No access or credentials captured._

## Opportunities (unpursued)
- Pending: 25 · unique: 25 · duplicates dropped: 44

## Remediation (suggested)
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb_protocols' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_capabilities' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_security_mode' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **host:10.129.3.20** — Reduce the exposure behind 'nmap_smb2_security_mode' on host:10.129.3.20; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'service_fingerprint' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_headers' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:10.129.3.20:80/tcp** — Reduce the exposure behind 'nmap_http_title' on service:10.129.3.20:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:darkness.htb:80/tcp** — Reduce the exposure behind 'web_endpoint' on service:darkness.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:darkness.htb:80/tcp** — Reduce the exposure behind 'wapiti_content_security_policy_configuration' on service:darkness.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:darkness.htb:80/tcp** — Reduce the exposure behind 'wapiti_clickjacking_protection' on service:darkness.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:darkness.htb:80/tcp** — Reduce the exposure behind 'wapiti_mime_type_confusion' on service:darkness.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_
- **service:darkness.htb:80/tcp** — Reduce the exposure behind 'wapiti_unencrypted_channels' on service:darkness.htb:80/tcp; validate against the captured evidence before acting. _(suggested — derived from observed state, not a signature match)_

## Decision trail
- Audit events: 100 · integrity verified: True
- By event: {'orchestrator': 53, 'gateway_decision': 24, 'execution_result': 23}

## Timeline
- turn 0 [-] **start**: engagement ENG-HTB-DARKNESS
- turn 1 [recon] **proposed**: tcp_scan -> 10.129.3.20
- turn 1 [recon] **executed**: tcp_scan status=ok +facts=11 +opps=25
- turn 2 [recon] **proposed**: tcp_scan -> darkness.htb
- turn 2 [recon] **executed**: tcp_scan status=ok +facts=0 +opps=0
- turn 2 [recon] **advance**: all installed tools tried drained phase 'recon'
- turn 3 [enumeration] **proposed**: smb_enum -> 10.129.3.20
- turn 3 [enumeration] **executed**: smb_enum status=ok +facts=32 +opps=0
- turn 4 [enumeration] **proposed**: smb_shares -> 10.129.3.20
- turn 4 [enumeration] **executed**: smb_shares status=ok +facts=0 +opps=0
- turn 5 [enumeration] **proposed**: vhost_fuzz -> darkness.htb
- turn 5 [enumeration] **executed**: vhost_fuzz status=ok +facts=0 +opps=0
- turn 6 [enumeration] **proposed**: http_enum -> darkness.htb
- turn 6 [enumeration] **executed**: http_enum status=ok +facts=2 +opps=0
- turn 7 [enumeration] **proposed**: web_content -> darkness.htb
- turn 7 [enumeration] **executed**: web_content status=ok +facts=20 +opps=0
- turn 8 [enumeration] **proposed**: ffuf -> darkness.htb
- turn 8 [enumeration] **executed**: ffuf status=ok +facts=1 +opps=0
- turn 9 [enumeration] **proposed**: service_scan -> 10.129.3.20
- turn 9 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 10 [enumeration] **proposed**: gobuster -> darkness.htb
- turn 10 [enumeration] **executed**: gobuster status=error +facts=0 +opps=0
- turn 11 [enumeration] **proposed**: service_scan -> 10.129.3.20
- turn 11 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 12 [enumeration] **proposed**: smb_enum -> 10.129.3.20
- turn 12 [enumeration] **executed**: smb_enum status=ok +facts=0 +opps=0
- turn 13 [enumeration] **proposed**: katana -> darkness.htb
- turn 13 [enumeration] **executed**: katana status=ok +facts=2 +opps=0
- turn 14 [enumeration] **proposed**: http_enum -> 10.129.3.20
- turn 14 [enumeration] **executed**: http_enum status=ok +facts=0 +opps=0
- turn 15 [enumeration] **proposed**: smb_shares -> 10.129.3.20
- turn 15 [enumeration] **executed**: smb_shares status=ok +facts=0 +opps=0
- turn 16 [enumeration] **proposed**: service_scan -> 10.129.3.20
- turn 16 [enumeration] **executed**: service_scan status=ok +facts=0 +opps=0
- turn 17 [enumeration] **proposed**: httpx -> darkness.htb
- turn 17 [enumeration] **executed**: httpx status=error +facts=0 +opps=0
- turn 18 [enumeration] **proposed**: arjun -> darkness.htb
- turn 18 [enumeration] **executed**: arjun status=ok +facts=0 +opps=0
- turn 19 [enumeration] **advance**: model drained phase 'enumeration'
- turn 20 [exploit] **proposed**: smb_vuln -> 10.129.3.20
- turn 20 [exploit] **executed**: smb_vuln status=ok +facts=0 +opps=0
- turn 21 [exploit] **proposed**: wapiti -> darkness.htb
- turn 21 [exploit] **executed**: wapiti status=ok +facts=8 +opps=0
- turn 22 [exploit] **proposed**: dalfox -> 10.129.3.20
- turn 22 [exploit] **denied**: approval denied by operator
- turn 23 [exploit] **proposed**: sqlmap -> darkness.htb
- turn 23 [exploit] **executed**: sqlmap status=ok +facts=0 +opps=0
- turn 24 [exploit] **proposed**: dalfox -> darkness.htb
- turn 24 [exploit] **executed**: dalfox status=ok +facts=0 +opps=0
- turn 25 [exploit] **proposed**: smb_vuln -> 10.129.3.20
- turn 25 [exploit] **executed**: smb_vuln status=ok +facts=0 +opps=0
- turn 26 [exploit] **advance**: model drained phase 'exploit'
- turn 26 [done] **stop**: all permitted phases drained (model surfaced no new reachable action); 25 opportunity(ies) left unpursued

---
_Generated by the CAPIS reporting component._

## LLM analysis of findings

## Attack-surface summary

The collected data identifies one apparent Windows host, **10.129.3.20** (`darkness.htb`), with TCP services on **53, 80, 135, 139, and 445**. The `darkness.htb:80` entry appears to refer to the same web service as `10.129.3.20:80`; it is not evidence of a separate host. The data does not establish whether these services are reachable beyond the assessment network.

The main exposed surfaces are an IIS-hosted website and Windows RPC/NetBIOS/SMB services. SMB negotiation reported SMB 2.02 through 3.11 and required message signing for SMB 2.02. No authentication results, share permissions, DNS behavior, Windows build, or patch level were collected, so default/weak credentials and version-specific vulnerabilities cannot be assessed from these facts alone.

## Service observations and recommended checks

- **HTTP — `10.129.3.20:80`** (also reported as `darkness.htb:80`)  
  Fingerprinting identified **Microsoft IIS 10.0** and the page title “Darkness Security.” The root page returned HTTP 200. The scanner reported no CSP, `X-Frame-Options`, or `X-Content-Type-Options` at `/`; it also reported no HTTPS redirection, meaning requests over HTTP are served in clear text. These are configuration observations, not evidence of an application vulnerability. IIS 10.0 alone does not establish the Windows build or patch status. The hostname-based entry appears to be the same endpoint, but the `unknown` service label provides no additional fingerprinting information.  
  **Next checks:** Review the site’s publicly accessible pages and response headers, confirm whether HTTPS is available and whether sensitive functions or data are served only over HTTP, and inventory visible authentication surfaces and application components. Check the Windows/IIS build and patch level through an approved administrative or asset-inventory source. No evidence about default or weak authentication was collected.

- **DNS — `10.129.3.20:53/tcp`**  
  The service is labeled `domain`, but no DNS records, server identity, recursion behavior, or zone-transfer policy were collected. The data is too thin to assess exposure beyond the presence of the TCP listener.  
  **Next checks:** Use approved, low-impact DNS queries to identify relevant records and verify whether recursion is restricted to intended clients and zone transfers are limited to authorized peers.

- **Microsoft Windows RPC — `10.129.3.20:135/tcp`**  
  The endpoint mapper is exposed. No RPC interfaces or access-control behavior were enumerated, so the available RPC surface and any authentication concerns are unknown.  
  **Next checks:** Perform non-invasive RPC endpoint/interface enumeration and document which interfaces are reachable without credentials versus with approved credentials.

- **NetBIOS session service — `10.129.3.20:139/tcp`**  
  The port is open, but no NetBIOS name, workgroup, session, or authentication details were collected. Its incremental exposure relative to SMB on port 445 is therefore unclear.  
  **Next checks:** Verify the host/workgroup information disclosed and whether unauthenticated session establishment or name enumeration is permitted; confirm whether this legacy-facing service is required.

- **SMB — `10.129.3.20:445/tcp`**  
  Negotiation reported SMB dialects **2.02, 2.10, 3.00, 3.02, and 3.11**. SMB1 was not listed among the observed dialects. Message signing was reported as enabled and required for SMB 2.02; this is a useful integrity control, but the collected result does not establish signing behavior for every dialect or assess share permissions. No shares, account policy, or authentication results were collected, so anonymous access and weak/default credentials remain unverified.  
  **Next checks:** With authorization, enumerate shares and permissions using both unauthenticated access and approved test credentials; verify signing requirements across negotiated dialects and review SMB-related account/lockout policy. Confirm whether SMB is intended to be reachable from the relevant network segments.

## Evidence limits

The findings are primarily service fingerprints and basic protocol/header observations. They do **not** establish exploitable vulnerabilities, weak credentials, accessible sensitive data, or patch status. Follow-up should prioritize configuration and access-control verification rather than inferring risk from service names or version labels alone.
