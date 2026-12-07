# PROJECT_SPEC.md: PKI and TLS Inspection Lab

Repo name: `PKI-and-TLS-Inspection` (Python package `tlslab`, Containerlab lab name `tlslab`)
Owner: Hank Shih (github.com/hanksqt)
Spec date: 2026-12-07
Target effort: about 100 hours, so 8 to 10 weeks at 10 to 12 hours a week

## 0. How to use this document

This file is the single source of truth for the build. Claude Code should be able to build the whole repo from it with no other context. Work the phases in section 4 in order. Do not start a phase until the previous phase's acceptance check passes.

Rules for whoever builds this (human or Claude Code):

1. Every phase ends with a command that prints PASS or exits non-zero. A phase is done only when that command passes.
2. Never commit a private key. Everything under `pki/out/` and `build/` is generated and gitignored. CI rebuilds the PKI from scratch on every run.
3. Keep the repo inside the WSL filesystem (for example `~/code/PKI-and-TLS-Inspection`), not under `/mnt/c`. Bind mounts, file permissions and exec bits break on the Windows drive, and it is much slower.
4. When this spec and reality disagree, trust reality, fix the code, and update the spec section in the same commit.

### 0.1 What was actually tested while writing this spec

I prototyped the risky parts on Ubuntu 24.04 with the exact package versions listed in section 3.2, outside of Containerlab. Treat these as known good:

| Piece | Status | What was run |
|---|---|---|
| OpenSSL PKI build (`ca.cnf`, `build_pki.sh`, `stage_pki.sh`, `publish_crl.sh`, `revoke.sh`) | Tested | Built both hierarchies, verified every chain and CRL with `openssl verify` |
| OpenSSL OCSP responder plus a Python OCSP client (`cryptography`) | Tested | Got `good` and `revoked` answers, verified the responder signature |
| nginx serving all `*.ext.test` personas by SNI on one IP, plus mTLS | Tested | curl direct to each persona gave the expected verify result |
| Squid 6.14 explicit proxy: bump, splice by SNI, terminate | Tested | Issuer swaps to `Corp TLS Inspection CA` on bump, stays public on splice |
| Squid server cert policy (`sslproxy_cert_error` with `ssl_error` ACLs) | Tested | Expired and revoked get a 503 block page, self-signed and wrong host get an untrusted forged cert |
| Squid `crlfile=` revocation, and the stale CRL outage | Tested | A CRL past nextUpdate blocks every decrypted site with `X509_V_ERR_CRL_HAS_EXPIRED` |
| Squid AIA fetching vs a local intermediate store | Tested | AIA fetch plus `crlfile` failed (see 2.9), `sslproxy_foreign_intermediate_certs` fixed it |
| Squid cert validator helper doing OCSP (Python) | Tested | Revoked cert blocked by OCSP with no CRL configured |
| SPKI pin check through the proxy | Tested | Spliced site matches the pin, bumped site does not |
| `cryptography` WebPKI verifier (`PolicyBuilder`) on the lab certs | Tested | Correct pass and fail for every persona |
| Containerlab topology, VLANs, nftables, transparent interception | Not tested | Docker Hub was blocked in my workspace, so no containers. Expect to debug here |
| step-ca 0.30.2, ACME with step CLI 0.31.0, renewal | Not tested | Package downloads and checksums verified, configs written from the docs |

Anything not tested is marked "(not tested)" where it appears.

## 1. Goal, problem statement, scope and non goals

### 1.1 Goal

Build a self-checking lab where an edge firewall decrypts outbound TLS like a Palo Alto doing SSL Forward Proxy, driven by a decryption policy written in YAML, backed by two real certificate hierarchies, with revocation checking (CRL and OCSP), short-lived internal certs issued over ACME, and a certificate inventory scanner. GitHub Actions stands the whole lab up on every push, runs every scenario in section 2.8, and tears it down.

### 1.2 Problem statement

Two problems that network security and NOC teams deal with all the time:

1. **TLS decryption is easy to turn on and hard to run well.** Most outbound traffic is encrypted, so an NGFW or proxy can't see threats unless it decrypts. Turning that on breaks things: apps that pin certificates, servers that need client certs, devices that don't trust the inspection CA, privacy-sensitive categories like banking. The proxy also has to decide what to do when the server's own cert is expired, revoked or untrusted. Getting the exclusions and the certificate checks right is the actual job.
2. **Certificates cause outages.** Expired certs, missing intermediates, a CRL nobody refreshed, a renewal job that died. These cause outages at real companies every year, and they are found by someone's phone ringing, not by monitoring.

Who has these problems: firewall and proxy engineers running decryption (Palo Alto, Fortinet, Zscaler, Squid), PKI owners, and NOC teams that get paged for cert expiry.

### 1.3 Scope

1. Two PKIs built from scratch: a simulated public web PKI (root, issuing CA, CRL, OCSP) and a corporate PKI (offline root, name-constrained issuing CA running in step-ca with ACME, and a TLS inspection CA).
2. An "internet" web server hosting a dozen certificate personas (good, expired, revoked, self-signed, wrong host, incomplete chain, pinned, mTLS, and so on).
3. An edge firewall (nftables) with three VLAN zones (corp, guest, services) and a TLS inspecting proxy (Squid) in both explicit and transparent modes.
4. A decryption policy as code: YAML rulebase plus a decryption profile, linted and rendered into Squid config, with golden-file tests.
5. Revocation enforcement at the proxy: CRL with a sync job, and OCSP through a Squid validator helper written in Python.
6. Internal services that get 5 minute certs from step-ca over ACME and renew automatically.
7. A certificate inventory scanner with JSON, Markdown and HTML reports.
8. A scenario runner and a decryption log report, all in CI.

### 1.4 Non goals

1. Not a production proxy config. Squid stands in for an NGFW so the lab is free and open source.
2. No Palo Alto VM. PAN-OS images are licensed. The mapping to PAN-OS concepts is documented instead (appendix B).
3. No content inspection after decryption (no IPS, no AV, no DLP). The lab stops at "we can see the plaintext URL".
4. No HTTP/3 or QUIC inspection. QUIC is blocked at the firewall to force TCP, which is what most NGFW deployments do too.
5. No real public internet access from inside the lab. Every name resolves to lab IPs through a static hosts file.
6. No firewall rule auditing and no alert playbooks. Those are separate planned projects.
7. No IPv6. Everything is IPv4 to keep the topology table readable.

## 2. Architecture

### 2.1 Component overview

```
                         Windows 11 laptop
 +----------------------------------------------------------------------+
 |  WSL2 (Ubuntu 24.04, kernel 6.6.x)                                    |
 |                                                                      |
 |   repo/  --make pki/stage--> pki/out/ , build/pki/<node>/, build/publish/
 |   repo/  --tlslab policy render--> build/squid/policy.conf           |
 |   repo/  --make images--> tlslab/{base,fw,web,ca,intranet,client}    |
 |                                                                      |
 |   Docker Engine + Containerlab 0.83 ---- deploys tlslab.clab.yml      |
 |                                                                      |
 |   .venv/bin/tlslab lab ...  (docker exec into nodes: scenarios,      |
 |                              policy apply, scan, log report)         |
 +----------------------------------------------------------------------+
```

The Python package `tlslab` has six parts:

| Module | Runs where | Job |
|---|---|---|
| `tlslab.policy` | laptop, CI | Load, lint and render `policy/*.yaml` into Squid config |
| `tlslab.validator` | fw node (Squid helper) | Squid cert validator helper that adds OCSP checks |
| `tlslab.scan` | noc node | Certificate inventory scanner |
| `tlslab.squidlog` | laptop, CI | Parse Squid's `tlsinspect` access log, build the decryption report |
| `tlslab.probe` | client nodes | TLS probe used by scenarios (issuer, verify result, pin, HTTP status) |
| `tlslab.labctl` | laptop, CI | Drive the running lab: wait, scenarios, apply policy, check scan |

### 2.2 Network topology

```
                                 "INTERNET"  203.0.113.0/24
                              +-------------------------------+
                              | web-ext  eth1 203.0.113.10/24 |
                              | nginx: 12 *.ext.test personas |
                              | pki.ext.test  (AIA + CRLs)    |
                              | ocsp.ext.test (OCSP responder)|
                              +---------------+---------------+
                                              | eth1
                                              |
                                              | eth2 203.0.113.1/24
                              +---------------+---------------+
                              | fw   nftables + Squid 6.14    |
                              | eth1.10 10.10.10.1/24 (CORP)  |
                              | eth1.20 10.20.20.1/24 (GUEST) |
                              | eth1.30 10.30.30.1/24 (SVCS)  |
                              +---------------+---------------+
                                              | eth1  802.1Q trunk: VLAN 10,20,30
                                              |
                                              | eth1
               +------------------------------+------------------------------+
               | sw1   Linux bridge, vlan_filtering=1                        |
               | eth2 acc V10   eth3 acc V20   eth4 acc V30   eth5 acc V30   eth6 acc V30
               +----+--------------+--------------+--------------+------------+---+
                    | eth2         | eth3         | eth4         | eth5         | eth6
                    |              |              |              |              |
                    | eth1         | eth1         | eth1         | eth1         | eth1
             +------+-----+ +------+-----+ +------+-----+ +------+------+ +-----+------+
             | client1    | | guest1     | | ca         | | intranet    | | noc        |
             | 10.10.10.10| | 10.20.20.10| | 10.30.30.10| | 10.30.30.20 | | 10.30.30.40|
             | VLAN 10    | | VLAN 20    | | VLAN 30    | | VLAN 30     | | VLAN 30    |
             | managed    | | unmanaged  | | step-ca    | | nginx+ACME  | | scanner    |
             +------------+ +------------+ +------------+ +-------------+ +------------+

 Out of band: every node also has eth0 on the Containerlab management network
 172.20.23.0/24 (bridge tlslab-mgmt). Nothing in the lab resolves to a management
 IP, and endpoints replace the eth0 default route, so lab traffic always crosses fw.
```

### 2.3 Nodes, interfaces, IPs, VLANs, ASNs and roles

There is no BGP or OSPF in this lab, on purpose (routing is covered by Routing-Lab-as-Code). Every node routes statically, so the ASN column is "none" throughout.

| Node | Image | Interface | Peer | IP address | VLAN | ASN | Role |
|---|---|---|---|---|---|---|---|
| sw1 | tlslab/base | eth1 | fw:eth1 | none (L2) | trunk 10,20,30 | none | Access switch, uplink trunk to fw |
| sw1 | tlslab/base | eth2 | client1:eth1 | none (L2) | access 10 | none | Corp access port |
| sw1 | tlslab/base | eth3 | guest1:eth1 | none (L2) | access 20 | none | Guest access port |
| sw1 | tlslab/base | eth4 | ca:eth1 | none (L2) | access 30 | none | Services access port |
| sw1 | tlslab/base | eth5 | intranet:eth1 | none (L2) | access 30 | none | Services access port |
| sw1 | tlslab/base | eth6 | noc:eth1 | none (L2) | access 30 | none | Services access port |
| fw | tlslab/fw | eth1.10 | sw1:eth1 (tagged 10) | 10.10.10.1/24 | 10 | none | Corp gateway, explicit proxy on :3128 |
| fw | tlslab/fw | eth1.20 | sw1:eth1 (tagged 20) | 10.20.20.1/24 | 20 | none | Guest gateway |
| fw | tlslab/fw | eth1.30 | sw1:eth1 (tagged 30) | 10.30.30.1/24 | 30 | none | Services gateway |
| fw | tlslab/fw | eth2 | web-ext:eth1 | 203.0.113.1/24 | untagged | none | Internet edge, masquerade outbound |
| web-ext | tlslab/web | eth1 | fw:eth2 | 203.0.113.10/24 | untagged | none | "Internet": personas, PKI repo, OCSP |
| client1 | tlslab/client | eth1 | sw1:eth2 | 10.10.10.10/24, gw 10.10.10.1 | 10 | none | Managed corp laptop, trusts Corp Root |
| guest1 | tlslab/client | eth1 | sw1:eth3 | 10.20.20.10/24, gw 10.20.20.1 | 20 | none | Unmanaged device, public roots only |
| ca | tlslab/ca | eth1 | sw1:eth4 | 10.30.30.10/24, gw 10.30.30.1 | 30 | none | Corp Issuing CA 1 (step-ca, ACME on :9000) |
| intranet | tlslab/intranet | eth1 | sw1:eth5 | 10.30.30.20/24, gw 10.30.30.1 | 30 | none | Internal web app, 5 minute ACME certs |
| noc | tlslab/client | eth1 | sw1:eth6 | 10.30.30.40/24, gw 10.30.30.1 | 30 | none | NOC box, runs the cert scanner |

Link list (must match `tlslab.clab.yml` exactly):

| # | Endpoint A | Endpoint B | Carries |
|---|---|---|---|
| 1 | sw1:eth1 | fw:eth1 | 802.1Q trunk, VLAN 10, 20, 30 |
| 2 | sw1:eth2 | client1:eth1 | VLAN 10 untagged |
| 3 | sw1:eth3 | guest1:eth1 | VLAN 20 untagged |
| 4 | sw1:eth4 | ca:eth1 | VLAN 30 untagged |
| 5 | sw1:eth5 | intranet:eth1 | VLAN 30 untagged |
| 6 | sw1:eth6 | noc:eth1 | VLAN 30 untagged |
| 7 | fw:eth2 | web-ext:eth1 | 203.0.113.0/24 untagged |

Address choices: 203.0.113.0/24 is TEST-NET-3 (RFC 5737) so it can never collide with a real network. `.test` is reserved by RFC 2606, so no lab name can leak into real DNS. The management range 172.20.23.0/24 avoids Containerlab's default 172.20.20.0/24 and the routing lab's 172.20.21.0/24, so both labs can run side by side.

### 2.4 Name resolution

No DNS server. `lab/hosts` is appended to `/etc/hosts` on every node at boot, and Squid uses `hosts_file /etc/hosts` with `dns_nameservers 127.0.0.1` so it can never ask Docker's resolver about a real name.

```
# lab/hosts: the only name resolution in the lab
203.0.113.10  good.ext.test bank.ext.test pinned.ext.test mtls.ext.test blocked.ext.test
203.0.113.10  revoked.ext.test expired.ext.test wronghost.ext.test selfsigned.ext.test
203.0.113.10  incomplete.ext.test victim-a.ext.test victim-b.ext.test
203.0.113.10  pki.ext.test ocsp.ext.test
10.10.10.1    fw.corp.test proxy.corp.test
10.30.30.10   ca.corp.test
10.30.30.20   intranet.corp.test
10.30.30.40   noc.corp.test
```

### 2.5 Firewall zones and rules (nftables on fw)

| From \ To | fw itself | CORP (V10) | GUEST (V20) | SERVICES (V30) | INTERNET |
|---|---|---|---|---|---|
| CORP | ICMP, tcp 3128 (explicit proxy), redirected 3129/3130 | n/a | drop | tcp 80, 443, ICMP | tcp 80/443 redirected into Squid, UDP 443 dropped (QUIC), ICMP |
| GUEST | ICMP, tcp 3128, redirected 3129/3130 | drop | n/a | drop (named counter) | tcp 80/443 redirected into Squid, UDP 443 dropped, ICMP |
| SERVICES | ICMP | drop | drop | n/a | tcp 80, 443, ICMP (masqueraded, not inspected) |
| INTERNET | drop | drop | drop | drop | n/a |

Return traffic is allowed by `ct state established,related`. Everything leaving eth2 is masqueraded to 203.0.113.1, so web-ext needs no routes back into the lab.

### 2.6 PKI design

Two hierarchies, built by `scripts/build_pki.sh` with OpenSSL, all keys EC P-256.

| CA | Signed by | Validity | Constraints | Key lives in | Purpose |
|---|---|---|---|---|---|
| Lab Public Root CA | self | 2024-01-01 to 2034-01-01 | CA, no pathlen | `pki/out/private` only | Stands in for a public root in every OS trust store |
| Lab Public Issuing CA 1 | Lab Public Root CA | 2024 to 2031 | pathlen 0, EKU serverAuth, clientAuth, OCSPSigning | `pki/out/private` only (CA signing happens on the laptop) | Issues every `*.ext.test` cert, CRL every 7 days |
| Lab Public OCSP Responder | Issuing CA 1 | 90 days | EKU OCSPSigning (critical), ocsp-nocheck | web-ext | Delegated OCSP signer |
| Corp Root CA | self | 2024 to 2034 | CA | `pki/out/private` only, never on a node ("offline root") | Corporate trust anchor pushed to managed devices |
| Corp Issuing CA 1 | Corp Root CA | 2024 to 2029 | pathlen 0, nameConstraints permitted DNS `corp.test` | ca node (step-ca) | Issues internal certs over ACME, 5 minute default |
| Corp TLS Inspection CA | Corp Root CA | 2024 to 2029 | pathlen 0, no name constraints | fw node (Squid) | Signs the forged certs Squid shows clients ("forward trust") |

Design decisions worth explaining in an interview:

1. The inspection CA is a subordinate of the corp root, not a new root. Managed devices already trust the corp root, so nothing new gets pushed to them, and the inspection CA can be revoked or rotated on its own.
2. The issuing CA is name constrained to `corp.test`. If the step-ca key leaks, it still can't mint a cert for `bank.ext.test`. The inspection CA can't be name constrained, because its whole job is signing any name. That's why it gets the tightest key handling of anything in the lab.
3. Corp certs are short-lived (5 minutes) and there is no CRL or OCSP for them. Short lifetimes replace revocation. Public certs live 90 days and need CRL and OCSP. The lab shows both models side by side.
4. Squid sends the inspection CA automatically with every forged cert, so `tls-cert=` must point at the inspection CA certificate only. Putting the root in there too just wastes bytes (tested).
5. AIA `caIssuers` URLs must serve DER, not PEM. Squid's AIA fetch silently failed on PEM in the prototype.

### 2.7 Certificate personas on web-ext

| Persona | Cert | Served chain | Point of the persona |
|---|---|---|---|
| good.ext.test | valid | leaf + issuing | Baseline, gets decrypted |
| bank.ext.test | valid | leaf + issuing | Category `financial-services`, never decrypted |
| pinned.ext.test | valid | leaf + issuing | client1 pins its SPKI, decryption breaks it |
| mtls.ext.test | valid, nginx requires a client cert | leaf + issuing | Decryption breaks client cert auth |
| blocked.ext.test | valid | leaf + issuing | Category `malware`, connection terminated |
| revoked.ext.test | revoked at build time (keyCompromise) | leaf + issuing | Revocation checking |
| expired.ext.test | expired 2024-05-02 | leaf + issuing | Expiry checking |
| wronghost.ext.test | SAN is `other.ext.test` only | leaf + issuing | Hostname mismatch |
| selfsigned.ext.test | self-signed | leaf only | Untrusted issuer |
| incomplete.ext.test | valid | leaf only, intermediate missing | Incomplete chain, AIA vs intermediate store |
| victim-a.ext.test | valid, revoked live in B05 | leaf + issuing | CRL propagation delay |
| victim-b.ext.test | valid, revoked live in B06 | leaf + issuing | OCSP is immediate |
| pki.ext.test (HTTP) | n/a | n/a | Serves `pub-root.crt`, `pub-issuing.crt` (DER) and both CRLs |
| ocsp.ext.test (HTTP) | n/a | n/a | Reverse proxy to `openssl ocsp` on 127.0.0.1:2560 |

### 2.8 Expected behaviour (the scenario matrix)

This is the contract. `verify/scenarios.yaml` encodes it and CI enforces it. "Core" scenarios run twice, once through the explicit proxy and once transparently intercepted.

Core scenarios (modes: explicit and intercept):

| ID | From | Target | Policy decision | What the client sees | Squid log |
|---|---|---|---|---|---|
| S01 | client1 | good.ext.test | decrypt | HTTP 200, issuer CN `Corp TLS Inspection CA`, verified | `bump=bump`, full URL logged |
| S02 | client1 | bank.ext.test | no-decrypt (financial-services) | HTTP 200, issuer CN `Lab Public Issuing CA 1` | `bump=splice` |
| S03 | client1 | blocked.ext.test | terminate (malware) | TLS handshake fails, no HTTP | `bump=terminate` |
| S04 | client1 | expired.ext.test | decrypt, profile blocks expired | HTTP 503 Squid error page over a trusted forged cert | `cert_errors` has `X509_V_ERR_CERT_HAS_EXPIRED` |
| S05 | client1 | revoked.ext.test | decrypt, profile blocks revoked | HTTP 503 | `cert_errors` has `X509_V_ERR_CERT_REVOKED` |
| S06 | client1 | selfsigned.ext.test | decrypt, forward untrust | Verify fails (self-signed), issuer is the site itself | `cert_errors` has `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` |
| S07 | client1 | wronghost.ext.test | decrypt, forward untrust | Verify fails (hostname mismatch), issuer `Corp TLS Inspection CA` | `bump=bump` |
| S08 | client1 | incomplete.ext.test | decrypt, proxy completes the chain | HTTP 200, issuer `Corp TLS Inspection CA` | `bump=bump` |
| S09 | client1 | pinned.ext.test | no-decrypt (pinned app) | Pin matches | `bump=splice` |
| S10 | client1 | mtls.ext.test with client cert | no-decrypt (client cert app) | HTTP 200, body names `CN=mtls-client` | `bump=splice` |
| S11 | guest1 | good.ext.test | no-decrypt (guest zone) | HTTP 200, issuer `Lab Public Issuing CA 1` | `bump=splice` |

Routing and segmentation scenarios (mode does not apply):

| ID | From | Target | Expected |
|---|---|---|---|
| S12 | guest1 | intranet.corp.test:443 | Connection times out, nft counter `guest_to_services_drop` increases |
| S13 | client1 | intranet.corp.test | HTTP 200, issuer CN `Corp Issuing CA 1`, not proxied (no Squid log line) |
| S14 | client1 | UDP 443 to 203.0.113.10 (QUIC) | Dropped, nft counter `quic_drop` increases |

Break scenarios (explicit mode, each one restores the default policy and PKI state when done):

| ID | Action | Expected |
|---|---|---|
| B01 | Apply `policy/demos/break-pinning.yaml` (decrypt pinned.ext.test) | Pin mismatch on S09 |
| B02 | Apply `policy/demos/break-mtls.yaml` (decrypt mtls.ext.test) | HTTP 400 from nginx ("No required SSL certificate was sent"), because Squid has no client cert to present (not tested) |
| B03 | Apply `policy/demos/decrypt-guests.yaml` | guest1 verify fails (unable to get local issuer), the reason guests are excluded |
| B04 | `scripts/publish_crl.sh --stale`, wait for crl-sync | S01 becomes HTTP 503 with `X509_V_ERR_CRL_HAS_EXPIRED`, scanner reports `CRL_STALE` critical. Then publish a fresh CRL and S01 recovers |
| B05 | CRL mode: `scripts/revoke.sh victim-a.ext.test` | victim-a blocked only after crl-sync installs the new CRL. Runner records seconds to block |
| B06 | OCSP mode (`policy/demos/ocsp-only.yaml`): `scripts/revoke.sh victim-b.ext.test` | victim-b blocked within validator cache TTL (5 s in the demo). Runner records seconds to block |
| B07 | Force ACME renewal on intranet | Serial number of intranet.corp.test changes, client1 sees the new cert |

Slow scenarios (nightly CI only):

| ID | Action | Expected |
|---|---|---|
| L01 | Wait up to 6 minutes | `step ca renew --daemon` renews intranet with no help, serial changes |
| L02 | Cut the CA off the network (`ip link set eth1 down` on ca), wait for the 5 minute cert to expire | Scanner reports `CERT_EXPIRED` on intranet, client1 gets a verify failure. Bring the link back: renewal fails because the cert is expired, start.sh falls back to a fresh ACME order, service recovers. (Not `pkill step-ca`: step-ca is PID 1, so that stops the container, and containerlab 0.77 can't redeploy part of a running lab: `deploy --reconfigure --node-filter ca,intranet` removed both nodes, then refused because the lab already exists.) |

### 2.9 Decryption policy model and how it maps to Squid

The policy is a first-match rulebase plus a decryption profile, the same shape as a Palo Alto decryption policy plus decryption profile.

Squid processes TLS in three steps (`at_step SslBump1/2/3`). Step 1 sees the TCP connection or CONNECT, step 2 has the client's SNI, step 3 has the server's certificate. Decisions have to be made at the right step:

1. `peek` at step 1 for everyone, so the SNI is known at step 2.
2. At step 2, walk the rulebase in order: `terminate` becomes `ssl_bump terminate step2`, `no-decrypt` becomes `ssl_bump splice step2`, `decrypt` becomes `ssl_bump stare step2`.
3. At step 3, `ssl_bump bump step3 all`. Only stared connections reach step 3, and Squid now has the real server cert, so the forged cert can mimic it and the profile can judge it.

You cannot splice after staring or bump after peeking at step 2. That's why every decision lives at step 2.

Profile mapping (tested):

| Profile key | Value | Squid lines | What the client sees |
|---|---|---|---|
| `expired`, `not_yet_valid`, `revoked` | `block` | `sslproxy_cert_error deny <acl>` | 503 error page over a trusted forged cert |
| `untrusted_issuer`, `hostname_mismatch` | `forward-untrust` | `sslproxy_cert_error allow <acl>` | Squid signs with an untrusted or self-signed cert (`signUntrusted` or `signSelf`), so the client gets a cert warning, like PAN-OS Forward Untrust |
| `untrusted_issuer` | `block` | `sslproxy_cert_error deny <acl>` | 503 |
| `revocation_unknown` | `allow` | `sslproxy_cert_error allow <acl>` for `X509_V_ERR_UNABLE_TO_GET_CRL` | Soft-fail |
| anything not listed | | `sslproxy_cert_error deny all` | 503 |

Squid evaluates `sslproxy_cert_error` for each certificate error separately, and any denied error fails the connection. In the prototype the self-signed site failed even with `untrusted_issuer: forward-untrust` until `revocation_unknown` was allowed, because `crlfile=` adds `X509_V_ERR_UNABLE_TO_GET_CRL` for any issuer with no CRL loaded.

Incomplete chains: Squid can fetch a missing intermediate through AIA if `http_access` allows `transaction_initiator certificate-fetching`. In the prototype that fetch worked but validation then failed with `X509_V_ERR_KEYUSAGE_NO_CRL_SIGN` while `crlfile=` was set. Not sure of the root cause. Loading the intermediate through `sslproxy_foreign_intermediate_certs` fixed it. The lab keeps both lines and documents this. Palo Alto has the same operational habit of loading known intermediates (from memory of PAN-OS, check the docs).

### 2.10 Revocation design

| Path | Where | How | Latency | Failure mode |
|---|---|---|---|---|
| CRL | Squid `tls_outgoing_options crlfile=` | `crl-sync.sh` on fw fetches `http://pki.ext.test/pub-issuing.crl` every 30 s, checks its signature against the issuer, installs it and runs `squid -k reconfigure` | Up to sync interval plus CA publish interval | A CRL past nextUpdate fails every connection from that issuer (B04) |
| OCSP | Squid `sslcrtvalidator_program` running `tlslab-validator` | Helper reads the leaf and issuer Squid sends, asks the responder in the leaf's AIA, adds `X509_V_ERR_CERT_REVOKED` if revoked | Validator cache TTL | Responder down gives "unknown", handled by `revocation_unknown` |
| Short-lived certs | Corp PKI | 5 minute certs from step-ca, renewed at about 2/3 of lifetime | Lifetime | CA down means certs expire (L02) |

The policy's `revocation.method` (`crl`, `ocsp` or `both`) picks which Squid lines get rendered.

### 2.11 Traffic flows

Decrypted flow (S01, explicit mode):

```
client1                 fw (Squid :3128)                       web-ext :443
   | CONNECT good.ext.test:443 |                                    |
   |-------------------------->| step1 peek                         |
   | ClientHello SNI=good...   |                                    |
   |-------------------------->| step2: rule "decrypt" -> stare      |
   |                           | ClientHello (Squid's own) -------->|
   |                           |<-------- cert chain (Issuing CA 1) |
   |                           | step3: validate vs pub-root + CRL  |
   |                           |        profile: no errors -> bump  |
   |<-- forged good.ext.test cert signed by Corp TLS Inspection CA |
   | (client trusts Corp Root) |                                    |
   | GET / (plaintext to Squid)|------- GET / (new TLS session) --->|
   |<---------- 200 -----------|<--------------- 200 ---------------|
 access.log: CONNECT ... bump=bump  and  GET https://good.ext.test/ ... bump=bump
```

Spliced flow (S02): same until step 2, then rule "no-decrypt" makes Squid splice. Squid relays the client's own ClientHello, the client sees the real `Lab Public Issuing CA 1` chain, and the log has only the CONNECT line with `bump=splice` and no URL path.

ACME flow (intranet at boot):

```
intranet                                 ca (step-ca :9000)
  | nginx up on :80, webroot /var/www/acme  |
  | step ca certificate --provisioner acme  |
  |---- newOrder intranet.corp.test ------->|
  |<--- http-01 challenge token ------------|
  | writes token to /var/www/acme/.well-known/acme-challenge/
  |                                         |---- GET http://intranet.corp.test/.well-known/... (port 80)
  |<--- certificate (5 min, Corp Issuing CA 1) -|
  | nginx enables :443, reload              |
  | step ca renew --daemon (mTLS with the current cert, at ~2/3 of lifetime)
```

## 3. Repo structure and tech stack

### 3.1 Repo structure

```
PKI-and-TLS-Inspection/
├── README.md
├── CLAUDE.md
├── PROJECT_SPEC.md                  # this file
├── LICENSE                          # MIT
├── Makefile
├── pyproject.toml
├── .gitignore                       # pki/out/, build/, reports/*, .venv/, __pycache__/
├── tlslab.clab.yml                  # Containerlab topology (section 4, phase 4)
├── .github/workflows/
│   ├── ci.yml                       # lint, unit tests, golden policy, PKI build check
│   └── lab-ci.yml                   # deploy, scenarios, scan, report, destroy
├── images/
│   ├── base/Dockerfile              # ubuntu:24.04 + iproute2, nftables, curl, openssl, tcpdump
│   ├── fw/Dockerfile                # base + squid-openssl + tlslab venv (validator helper)
│   ├── web/Dockerfile               # base + nginx
│   ├── ca/Dockerfile                # base + step-ca + step CLI (.deb, checksum pinned)
│   ├── intranet/Dockerfile          # base + nginx + step CLI
│   └── client/Dockerfile            # python:3.13-slim + tlslab + curl, iproute2
├── lab/
│   ├── hosts                        # section 2.4
│   ├── common.sh                    # wait_ifaces, add_hosts, trust_anchors
│   └── nodes/
│       ├── sw1/start.sh
│       ├── fw/start.sh  fw/nftables.nft  fw/squid.conf  fw/crl-sync.sh
│       ├── web-ext/start.sh  web-ext/nginx.conf  web-ext/restart-ocsp.sh
│       ├── ca/start.sh  ca/ca.json
│       ├── intranet/start.sh  intranet/http.conf  intranet/https.conf
│       ├── client/start.sh          # shared by client1, guest1, noc
│       └── noc/inventory.yaml       # scanner inventory
├── pki/
│   ├── openssl/ca.cnf               # one config for every CA
│   └── out/                         # GENERATED, gitignored
├── build/                           # GENERATED, gitignored: pki/<node>/, publish/, squid/policy.conf
├── policy/
│   ├── decryption.yaml              # the real policy
│   └── demos/
│       ├── break-pinning.yaml
│       ├── break-mtls.yaml
│       ├── decrypt-guests.yaml
│       └── ocsp-only.yaml
├── scripts/
│   ├── preflight.sh                 # WSL2/Docker/Containerlab/kernel module checks
│   ├── build_pki.sh                 # tested
│   ├── stage_pki.sh                 # tested
│   ├── publish_crl.sh               # tested
│   ├── revoke.sh                    # tested
│   └── check_pki.sh                 # openssl assertions on the built PKI
├── tlslab/
│   ├── __init__.py  __main__.py  cli.py  durations.py  errors.py
│   ├── policy/      model.py  loader.py  lint.py  render.py  templates/policy.conf.j2
│   ├── validator/   protocol.py  ocsp.py  helper.py
│   ├── scan/        models.py  inventory.py  fetch.py  chain.py  revocation.py  checks.py  runner.py
│   │                report.py  templates/report.html.j2
│   ├── squidlog/    parse.py  summarize.py  report.py
│   ├── probe/       tls.py
│   └── labctl/      docker.py  checks.py  scenarios.py  runner.py  report.py
├── verify/
│   ├── scenarios.yaml               # section 2.8 as data
│   └── expected_scan.yaml           # findings the scanner must produce
├── tests/
│   ├── conftest.py                  # certificate factory fixtures
│   ├── golden/policy.conf           # rendered default policy
│   ├── fixtures/                    # squid logs, validator requests, sha1 cert, OCSP blobs
│   └── test_*.py
├── docs/
│   ├── architecture.md  decryption-policy.md  pki.md  scenarios.md
│   ├── palo-alto-mapping.md         # appendix B, expanded
│   └── interview-notes.md           # appendix A, in your own words
└── reports/                         # GENERATED (.gitkeep committed)
```

### 3.2 Tech stack with versions

Versions marked "seen" were the current release or package when this spec was written (2026-12-07). Pin what's pinned, and record what you actually got in the README.

| Component | Version | Where it runs | Notes |
|---|---|---|---|
| Windows 11 | current | laptop | Windows 10 21H2+ also works for WSL2 |
| WSL | 2.3.11 or newer | laptop | First release with the 6.6 kernel and loadable modules |
| WSL kernel | 6.6.x (checked config 6.6.107.1) | laptop | Has VLAN, bridge vlan_filtering, nf_tables, NAT redirect, ESP, all needed |
| Ubuntu (WSL distro) | 24.04 LTS | laptop | |
| Docker Engine | installed by the Containerlab quick setup script | WSL | Use Engine inside WSL, not Docker Desktop (see appendix C) |
| Containerlab | 0.83.0 (latest tag seen) | WSL, CI | Linux nodes run privileged by default |
| Base image | `ubuntu:24.04` | fw, web-ext, ca, intranet, sw1 | |
| Squid | 6.14 (`squid-openssl` 6.14-0ubuntu0.24.04.5) | fw | Tested. The plain `squid` package has no SSL bump, you need `squid-openssl` |
| nginx | 1.24.0 (Ubuntu) | web-ext, intranet | Tested (`ssl_reject_handshake` needs 1.19.4+) |
| OpenSSL | 3.0.13 (Ubuntu 24.04) | laptop, all nodes | Tested. `-crl_lastupdate/-crl_nextupdate` need 3.0+ |
| nftables | 1.0.9 (Ubuntu) | fw | Not tested |
| step-ca | 0.30.2 | ca | `.deb` sha256 `f8e43f0f2ba1e37121b75623993ea0bece5cc3a02b73eefc16e414d41c9fec71` (amd64) |
| step CLI | 0.31.0 | intranet, ca | `.deb` sha256 `dbea61cba1854e07625d8f064d83441c7f9232edd9440bc08a78614dcc8232fc` (amd64). Installs `/usr/bin/step-cli`, postinst links `/usr/bin/step` |
| Client image | `python:3.13-slim` | client1, guest1, noc | Scanner needs 3.13 for `SSLSocket.get_unverified_chain()` |
| Python on laptop and CI | 3.13 (3.12 also supported except the scanner's live fetch) | laptop, CI | Install 3.13 on WSL with `uv` |
| cryptography | `>=51,<52` (51.0.1 seen; prototyped on 50.0.1) | everywhere | Refuses to sign with SHA-1, so the SHA-1 fixture is made with OpenSSL |
| PyYAML | `>=6.0` (6.0.4 seen) | | |
| Jinja2 | `>=3.1` (3.1.6 seen) | | Squid config and HTML templates |
| pytest | `>=9.0` (9.2.0 seen) | | |
| pytest-cov | `>=6` | | |
| ruff | `>=0.17` (0.17.6 seen) | | Lint and format |
| shellcheck | preinstalled on GitHub runners | CI | `sudo apt install shellcheck` on WSL |
| GitHub Actions | `actions/checkout@v5`, `actions/setup-python@v6`, `actions/upload-artifact@v7` | CI | Same versions as Routing-Lab-as-Code |

Licences: Squid GPLv2+, step-ca and step CLI Apache 2.0, nginx BSD-2-Clause, OpenSSL Apache 2.0, Containerlab BSD-3-Clause, nftables GPLv2, cryptography Apache 2.0 or BSD. Everything is free and open source.

The step `.deb` files are amd64. If your laptop is ARM, swap to the `_arm64.deb` assets and their checksums from the same GitHub release pages.

### 3.3 Python package layout rules

1. Pure logic (policy model, lint, render, log parsing, scan checks, validator protocol) has no I/O and is unit tested without Docker or network.
2. I/O lives at the edges: `scan/fetch.py`, `scan/revocation.py` (HTTP), `validator/helper.py` (stdin/stdout), `labctl/docker.py` (subprocess). Everything above them takes an injected callable so tests pass fakes, the same pattern as the auditor's injected connection layer.
3. The validator helper must run on the fw image's Python 3.12. Don't use 3.13-only syntax in `tlslab/validator/`.
4. CLI entry point `tlslab` (argparse, subcommands). Second entry point `tlslab-validator` for Squid.

CLI surface (implement exactly these):

```
tlslab policy lint   FILE
tlslab policy render FILE [-o OUT]
tlslab scan          --inventory FILE [--out-dir DIR] [--fail-on low|medium|high|critical] [--format json,md,html]
tlslab report        squid-log FILE [--since EPOCH] [--out-dir DIR]
tlslab probe tls     --host H [--port 443] [--proxy HOST:PORT] [--cafile F]
                     [--client-cert F --client-key F] [--pin-file F] [--path /] [--timeout 5]
tlslab lab wait      [--timeout 240]
tlslab lab check     net|web|pki
tlslab lab scenarios [--group core|routing|break|slow|all] [--mode explicit|intercept|both]
                     [--only S01,S02] [--report reports/scenarios.md]
tlslab lab policy-apply FILE
tlslab lab check-scan REPORT_JSON EXPECTED_YAML
tlslab-validator     [--unknown report|ignore] [--timeout 3] [--debug]
```

Exit codes everywhere: 0 success or no findings at or above the threshold, 1 checks failed or findings found, 2 runtime error (unreachable, docker missing), 3 bad input file.

## 4. Build phases

Each phase lists goal, tasks, files, commands and a pass/fail acceptance check. Hours assume you're learning as you go.

### Phase 0: Workstation setup and preflight (2 h)

Goal: WSL2, Docker Engine, Containerlab, Python 3.13 and kernel modules ready.

Tasks:

1. In PowerShell (admin): `wsl --update` then `wsl --install -d Ubuntu-24.04`. Reboot if asked. `wsl --version` must show WSL 2.3.11 or newer and a 6.6.x kernel.
2. In Ubuntu: `sudo apt update && sudo apt install -y curl git make shellcheck`.
3. Install Docker Engine and Containerlab with the official quick setup script: `curl -sL https://containerlab.dev/setup | sudo -E bash -s "all"`. Then `sudo usermod -aG docker $USER`, close the terminal, `wsl --shutdown` from PowerShell, reopen.
4. Install Python 3.13 with uv: `curl -LsSf https://astral.sh/uv/install.sh | sh`, then `uv python install 3.13`.
5. Clone the repo into `~/code/`, never `/mnt/c`.
6. Write `scripts/preflight.sh` (below) and run it.

Files: `scripts/preflight.sh`.

`scripts/preflight.sh` must check, printing `PASS`/`FAIL` per line and exiting non-zero on any FAIL:

1. Running inside WSL2 or Linux (`uname -r`), kernel major.minor at least 6.6 (warn, not fail, on real Linux).
2. `sudo modprobe -a 8021q bridge nft_ct nft_redir nft_reject_inet nf_log_syslog` succeeds. These are `=m` in the WSL 6.6 config, so they must load. Print the hint `wsl --update` if this fails.
3. `docker info` works without sudo.
4. `containerlab version` works and is at least 0.60.
5. `openssl version` is 3.x.
6. `uv run --no-project --python 3.13 python -c 'import ssl; assert hasattr(ssl.SSLSocket, "get_unverified_chain")'` works. `--no-project` stops uv from building and syncing `.venv` once `pyproject.toml` exists.
7. The repo path does not start with `/mnt/`.
8. System clock is within 60 s of an HTTP Date header (`curl -sI https://github.com | grep -i ^date`). WSL clocks drift after sleep, and a drifting clock makes valid certs look "not yet valid".

Commands: `make preflight`

Acceptance check: `make preflight` prints 8 PASS lines and exits 0.

### Phase 1: Repo skeleton, tooling, fast CI (3 h)

Goal: empty but runnable package, lint, tests and the fast CI workflow green.

Tasks:

1. Create the tree from 3.1 with empty modules.
2. `pyproject.toml`:

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "tlslab"
version = "0.1.0"
description = "TLS inspection and PKI lab: decryption policy as code, revocation checking, certificate inventory scanning."
readme = "README.md"
requires-python = ">=3.12"
authors = [{ name = "Hank Shih" }]
license = { text = "MIT" }
dependencies = ["cryptography>=51,<52", "PyYAML>=6.0", "Jinja2>=3.1"]

[project.optional-dependencies]
dev = ["pytest>=9.0", "pytest-cov>=6", "ruff>=0.17"]

[project.scripts]
tlslab = "tlslab.cli:main"
tlslab-validator = "tlslab.validator.helper:main"

[tool.setuptools.packages.find]
include = ["tlslab*"]

[tool.setuptools.package-data]
tlslab = ["**/templates/*.j2"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-q -m 'not live and not slow'"
markers = [
  "live: needs the running lab",
  "slow: takes minutes",
  "openssl: shells out to the openssl binary",
]

[tool.ruff]
line-length = 100
target-version = "py312"
extend-exclude = ["*.md"]  # ruff 0.17 also formats code blocks in markdown
```

3. `tlslab/cli.py` with argparse subcommands from 3.3 that print "not implemented" and exit 2 for now. `tlslab/durations.py` parses `30s`, `5m`, `12h`, `7d` into `timedelta` (used by the scanner and inventory), with tests.
4. `Makefile` skeleton (full target list):

```make
# PKI and TLS Inspection Lab
# `make all` is the whole story: build PKI, build images, deploy, prove every
# scenario, scan, report, destroy. Every target is safe to run on its own.

TOPO    ?= tlslab.clab.yml
VENV    ?= .venv
TLSLAB  ?= $(VENV)/bin/tlslab
PY      ?= $(VENV)/bin/python
MODE    ?= both
GROUP   ?= core
ONLY    ?=
# containerlab is setuid for clab_admins members; CI passes CLAB="sudo containerlab".
CLAB    ?= containerlab

.PHONY: help preflight venv lint test pki pki-check stage policy images deploy redeploy wait \
        check-net check-web scenarios break slow scan report all destroy status clean \
        revoke crl-stale crl-fresh shell logs golden

help:
	@echo "make preflight   check WSL2, Docker, Containerlab, kernel modules, clock"
	@echo "make venv        create .venv with Python 3.13 and install tlslab[dev]"
	@echo "make test        unit tests only (no lab, no Docker)"
	@echo "make pki         build both PKIs into pki/out, then stage per node"
	@echo "make images      build the six lab images"
	@echo "make policy      lint and render policy/decryption.yaml into build/squid/"
	@echo "make deploy      stand up the lab"
	@echo "make scenarios   run scenarios (GROUP=core|routing|break|slow|all MODE=explicit|intercept|both)"
	@echo "make scan        run the certificate scanner on noc"
	@echo "make report      decryption log report from fw's access.log"
	@echo "make all         pki, images, policy, deploy, every scenario, scan, report, destroy"
	@echo "make destroy     tear the lab down"

preflight:
	bash scripts/preflight.sh

venv:
	uv venv --allow-existing --python 3.13 $(VENV)
	uv pip install --python $(PY) -e ".[dev]"

lint:
	$(VENV)/bin/ruff check .
	$(VENV)/bin/ruff format --check .
	shellcheck -e SC1091 $(wildcard scripts/*.sh lab/common.sh lab/nodes/*/*.sh)

test:
	$(PY) -m pytest

golden:
	$(TLSLAB) policy render policy/decryption.yaml -o tests/golden/policy.conf

pki:
	bash scripts/build_pki.sh
	bash scripts/stage_pki.sh

pki-check:
	bash scripts/check_pki.sh

stage:
	bash scripts/stage_pki.sh

policy:
	$(TLSLAB) policy lint policy/decryption.yaml
	@mkdir -p build/squid
	$(TLSLAB) policy render policy/decryption.yaml -o build/squid/policy.conf

images:
	docker build -t tlslab/base:latest     -f images/base/Dockerfile     images/base
	docker build -t tlslab/fw:latest       -f images/fw/Dockerfile       .
	docker build -t tlslab/web:latest      -f images/web/Dockerfile      images/web
	docker build -t tlslab/ca:latest       -f images/ca/Dockerfile       images/ca
	docker build -t tlslab/intranet:latest -f images/intranet/Dockerfile images/intranet
	docker build -t tlslab/client:latest   -f images/client/Dockerfile   .

deploy:
	$(CLAB) deploy -t $(TOPO)

redeploy:
	$(CLAB) deploy -t $(TOPO) --reconfigure

wait:
	$(TLSLAB) lab wait --timeout 240

check-net:
	$(TLSLAB) lab check net

check-web:
	$(TLSLAB) lab check web

scenarios:
	@mkdir -p reports
	$(TLSLAB) lab scenarios --group $(GROUP) --mode $(MODE) $(if $(ONLY),--only $(ONLY)) \
	  --report reports/scenarios-$(GROUP).md

break:
	$(MAKE) scenarios GROUP=break MODE=explicit

slow:
	$(MAKE) scenarios GROUP=slow MODE=explicit

scan:
	@mkdir -p reports
	docker exec -u $$(id -u):$$(id -g) clab-tlslab-noc tlslab scan --inventory /lab/noc/inventory.yaml \
	  --out-dir /lab/reports --format json,md,html || true
	$(TLSLAB) lab check-scan reports/scan.json verify/expected_scan.yaml

report:
	@mkdir -p reports
	docker exec clab-tlslab-fw cat /var/log/squid/access.log > reports/access.log
	$(TLSLAB) report squid-log reports/access.log --out-dir reports

all: venv pki images policy deploy wait check-net check-web
	$(MAKE) scenarios GROUP=core MODE=both
	$(MAKE) scenarios GROUP=routing MODE=explicit
	$(MAKE) break
	$(MAKE) scan
	$(MAKE) report
	$(MAKE) destroy

revoke:
	bash scripts/revoke.sh $(NAME)

crl-stale:
	bash scripts/publish_crl.sh --stale

crl-fresh:
	bash scripts/publish_crl.sh

shell:
	docker exec -it clab-tlslab-$(NODE) bash

logs:
	docker logs --tail 100 clab-tlslab-$(NODE)

status:
	$(CLAB) inspect -t $(TOPO)

destroy:
	$(CLAB) destroy -t $(TOPO) --cleanup

clean: destroy
	rm -rf pki/out build reports/*.md reports/*.json reports/*.html reports/*.log
```

5. `.github/workflows/ci.yml` (section 5.3), with only the steps whose files exist so far. Each later phase adds its own steps (phase 2 the PKI build, phase 4 the `lab/` shellcheck paths, phase 6 the golden and demo policy checks), so CI stays green without skipping anything silently.

Files: `pyproject.toml`, `Makefile`, `.gitignore`, `tlslab/**/__init__.py`, `tlslab/cli.py`, `tlslab/durations.py`, `tests/test_durations.py`, `tests/test_cli.py`, `.github/workflows/ci.yml`, `README.md` stub, `CLAUDE.md` (section 7), `LICENSE`.

Commands: `make venv && make lint && make test`

Acceptance check: `make lint && make test` exits 0 with at least 12 passing tests (durations plus CLI help for every subcommand), and the `ci` workflow is green on GitHub.

### Phase 2: Build both PKIs (6 h)

Goal: one command builds every certificate, stages per node, and proves the PKI is correct with `openssl verify`.

Tasks:

1. Add `pki/openssl/ca.cnf` and the four scripts below exactly as written. They were run end to end while writing this spec.
2. Write `scripts/check_pki.sh` with the assertions listed below.
3. Write `tests/test_pki_build.py` (marker `openssl`): runs `build_pki.sh` with `PKI_OUT` in a temp dir and checks, with `cryptography`, that every persona exists, that `wronghost.ext.test` has SAN `other.ext.test`, that `corp-issuing.crt` has a critical name constraint for `corp.test`, that `corp-inspect.crt` has `path_length=0`, that the CRL lists exactly one serial (revoked.ext.test) with reason keyCompromise, and that `stage_pki.sh` never copies `corp-root.key`, `pub-root.key` or `pub-issuing.key` anywhere under `build/`.

`pki/openssl/ca.cnf` (tested):

```ini
# One OpenSSL config for every CA in the lab. Each CA gets its own [ca_<name>]
# section; scripts pick one with `openssl ca -name ca_<name>`.
# The paths are relative to $ENV::PKI_OUT, so nothing here is machine specific.

[ default ]
out = $ENV::PKI_OUT

[ ca_pub_issuing ]
dir               = $out/pub-issuing
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
new_certs_dir     = $dir/newcerts
certificate       = $out/pub-issuing.crt
private_key       = $out/private/pub-issuing.key
default_md        = sha256
default_days      = 90
default_crl_days  = 7
policy            = policy_any
unique_subject    = no
copy_extensions   = none
email_in_dn       = no

[ ca_pub_root ]
dir               = $out/pub-root
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
new_certs_dir     = $dir/newcerts
certificate       = $out/pub-root.crt
private_key       = $out/private/pub-root.key
default_md        = sha256
default_days      = 1825
default_crl_days  = 30
policy            = policy_any
unique_subject    = no
copy_extensions   = none

[ ca_corp_root ]
dir               = $out/corp-root
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
new_certs_dir     = $dir/newcerts
certificate       = $out/corp-root.crt
private_key       = $out/private/corp-root.key
default_md        = sha256
default_days      = 1825
default_crl_days  = 30
policy            = policy_any
unique_subject    = no
copy_extensions   = none

[ policy_any ]
commonName        = supplied
organizationName  = optional

# ---------- extension profiles ----------

[ ext_root ]
basicConstraints       = critical, CA:true
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash

[ ext_pub_issuing ]
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
extendedKeyUsage       = serverAuth, clientAuth, OCSPSigning
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
authorityInfoAccess    = caIssuers;URI:http://pki.ext.test/pub-root.crt
crlDistributionPoints  = URI:http://pki.ext.test/pub-root.crl

[ ext_corp_issuing ]
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign, digitalSignature
nameConstraints        = critical, permitted;DNS:corp.test
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ ext_corp_inspect ]
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ ext_server ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = serverAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
subjectAltName         = $ENV::SAN
authorityInfoAccess    = OCSP;URI:http://ocsp.ext.test, caIssuers;URI:http://pki.ext.test/pub-issuing.crt
crlDistributionPoints  = URI:http://pki.ext.test/pub-issuing.crl

[ ext_client ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ ext_ocsp ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = critical, OCSPSigning
noCheck                = ignored
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ req ]
distinguished_name = req_dn
prompt             = no

[ req_dn ]
CN = placeholder
```

`scripts/build_pki.sh` (tested):

```bash
#!/usr/bin/env bash
# Builds every certificate the lab uses, from nothing, into $PKI_OUT.
# Two independent hierarchies:
#   Lab Public Trust  (stands in for the public web PKI the "internet" uses)
#   Corp              (the company's own PKI: issuing CA for step-ca, and the
#                      TLS inspection CA that Squid signs forged certs with)
# Private keys land in $PKI_OUT/private, which is gitignored. Nothing secret is
# ever committed; CI rebuilds the whole PKI on every run.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PKI_OUT="${PKI_OUT:-$HERE/pki/out}"
CNF="$HERE/pki/openssl/ca.cnf"
export SAN="DNS:placeholder.invalid"   # ca.cnf references $ENV::SAN

rm -rf "$PKI_OUT"
mkdir -p "$PKI_OUT/private" "$PKI_OUT/csr" "$PKI_OUT/certs"
chmod 700 "$PKI_OUT/private"

init_db() {                     # init_db <ca-dir-name>
  local d="$PKI_OUT/$1"
  mkdir -p "$d/newcerts"
  : > "$d/index.txt"
  echo 1000 > "$d/serial"
  echo 1000 > "$d/crlnumber"
}

newkey() {                      # newkey <name>  -> private/<name>.key (EC P-256)
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$PKI_OUT/private/$1.key" 2>/dev/null
  chmod 600 "$PKI_OUT/private/$1.key"
}

csr() {                         # csr <name> <subject>
  openssl req -new -config "$CNF" -key "$PKI_OUT/private/$1.key" \
    -subj "$2" -out "$PKI_OUT/csr/$1.csr"
}

sign() {                        # sign <ca-section> <name> <ext-section> <start> <end> [outdir]
  local outdir="${6:-$PKI_OUT/certs}"
  openssl ca -config "$CNF" -name "$1" -batch -notext -preserveDN \
    -extensions "$3" -startdate "$4" -enddate "$5" \
    -in "$PKI_OUT/csr/$2.csr" -out "$outdir/$2.crt" 2>/dev/null
}

selfsign_root() {               # selfsign_root <ca-section> <name> <subject>
  newkey "$2"; csr "$2" "$3"
  openssl ca -config "$CNF" -name "$1" -batch -notext -preserveDN -selfsign \
    -keyfile "$PKI_OUT/private/$2.key" -extensions ext_root \
    -startdate 20240101000000Z -enddate 20340101000000Z \
    -in "$PKI_OUT/csr/$2.csr" -out "$PKI_OUT/$2.crt" 2>/dev/null
}

# Validity windows. Everything is backdated to 2024 so the "expired" leaf can
# sit honestly inside its issuer's lifetime.
NOW=$(date -u +%Y%m%d%H%M%SZ)
LEAF_END=$(date -u -d '+90 days' +%Y%m%d%H%M%SZ)

for ca in pub-root pub-issuing corp-root; do init_db "$ca"; done

# ---- Lab Public Trust -------------------------------------------------------
selfsign_root ca_pub_root pub-root "/O=Lab Public Trust/CN=Lab Public Root CA"

newkey pub-issuing
csr pub-issuing "/O=Lab Public Trust/CN=Lab Public Issuing CA 1"
sign ca_pub_root pub-issuing ext_pub_issuing 20240101000000Z 20310101000000Z "$PKI_OUT"

leaf() {                        # leaf <name> <SAN> [start] [end]
  newkey "$1"; csr "$1" "/O=Lab Web/CN=$1"
  SAN="$2" sign ca_pub_issuing "$1" ext_server "${3:-$NOW}" "${4:-$LEAF_END}"
}

leaf good.ext.test       "DNS:good.ext.test"
leaf bank.ext.test       "DNS:bank.ext.test"
leaf pinned.ext.test     "DNS:pinned.ext.test"
leaf mtls.ext.test       "DNS:mtls.ext.test"
leaf blocked.ext.test    "DNS:blocked.ext.test"
leaf incomplete.ext.test "DNS:incomplete.ext.test"
leaf revoked.ext.test    "DNS:revoked.ext.test"
leaf wronghost.ext.test  "DNS:other.ext.test"              # SAN deliberately wrong
leaf expired.ext.test    "DNS:expired.ext.test" 20240201000000Z 20240502000000Z
leaf victim-a.ext.test   "DNS:victim-a.ext.test"    # valid now, revoked live in B05 (CRL path)
leaf victim-b.ext.test   "DNS:victim-b.ext.test"    # valid now, revoked live in B06 (OCSP path)

# Self-signed: no issuer at all, so it bypasses the CA entirely.
newkey selfsigned.ext.test
openssl req -x509 -new -config "$CNF" -key "$PKI_OUT/private/selfsigned.ext.test.key" \
  -subj "/O=Nobody/CN=selfsigned.ext.test" -days 90 \
  -addext "subjectAltName=DNS:selfsigned.ext.test" \
  -out "$PKI_OUT/certs/selfsigned.ext.test.crt"

# mTLS client identity and the delegated OCSP responder.
newkey mtls-client; csr mtls-client "/O=Lab Web/CN=mtls-client"
sign ca_pub_issuing mtls-client ext_client "$NOW" "$LEAF_END"
newkey ocsp-responder; csr ocsp-responder "/O=Lab Public Trust/CN=Lab Public OCSP Responder"
sign ca_pub_issuing ocsp-responder ext_ocsp "$NOW" "$LEAF_END"

# Revoke one leaf, then publish CRLs for both tiers.
openssl ca -config "$CNF" -name ca_pub_issuing -revoke "$PKI_OUT/certs/revoked.ext.test.crt" \
  -crl_reason keyCompromise 2>/dev/null
openssl ca -config "$CNF" -name ca_pub_issuing -gencrl -out "$PKI_OUT/pub-issuing.crl.pem" 2>/dev/null
openssl ca -config "$CNF" -name ca_pub_root    -gencrl -out "$PKI_OUT/pub-root.crl.pem"    2>/dev/null
openssl crl -in "$PKI_OUT/pub-issuing.crl.pem" -outform DER -out "$PKI_OUT/pub-issuing.crl"
openssl crl -in "$PKI_OUT/pub-root.crl.pem"    -outform DER -out "$PKI_OUT/pub-root.crl"

# ---- Corp -------------------------------------------------------------------
selfsign_root ca_corp_root corp-root "/O=Corp/CN=Corp Root CA"

newkey corp-issuing
csr corp-issuing "/O=Corp/CN=Corp Issuing CA 1"
sign ca_corp_root corp-issuing ext_corp_issuing 20240101000000Z 20290101000000Z "$PKI_OUT"

newkey corp-inspect
csr corp-inspect "/O=Corp/CN=Corp TLS Inspection CA"
sign ca_corp_root corp-inspect ext_corp_inspect 20240101000000Z 20290101000000Z "$PKI_OUT"

# ---- Bundles the nodes actually mount ---------------------------------------
cat "$PKI_OUT/pub-issuing.crt" "$PKI_OUT/pub-root.crt"  > "$PKI_OUT/pub-chain.pem"
cat "$PKI_OUT/corp-inspect.crt" "$PKI_OUT/corp-root.crt" > "$PKI_OUT/corp-inspect-chain.pem"
for n in good bank pinned mtls blocked revoked wronghost expired victim-a victim-b; do
  cat "$PKI_OUT/certs/$n.ext.test.crt" "$PKI_OUT/pub-issuing.crt" > "$PKI_OUT/certs/$n.ext.test.fullchain.pem"
done
# incomplete.ext.test deliberately gets NO fullchain: nginx serves the leaf alone.
cp "$PKI_OUT/certs/incomplete.ext.test.crt" "$PKI_OUT/certs/incomplete.ext.test.fullchain.pem"
cp "$PKI_OUT/certs/selfsigned.ext.test.crt" "$PKI_OUT/certs/selfsigned.ext.test.fullchain.pem"

echo "PKI built in $PKI_OUT"
```

`scripts/stage_pki.sh` (tested):

```bash
#!/usr/bin/env bash
# Copies only what each node needs out of pki/out into build/pki/<node>/, and
# publishes the Lab Public PKI repository (AIA certs and CRLs, DER) into
# build/publish/. Nodes mount their own folder read-only, so the firewall never
# sees the step-ca key and the CA never sees the inspection key.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${PKI_OUT:-$HERE/pki/out}"
B="$HERE/build"
rm -rf "$B/pki" "$B/publish"
mkdir -p "$B/publish" "$B/squid" "$HERE/reports"   # bind-mount sources must exist before deploy
for n in fw web-ext ca intranet client1 guest1 noc; do mkdir -p "$B/pki/$n"; done

# fw: inspection CA, upstream trust, the intermediate store, and the first CRL.
cp "$OUT/corp-inspect.crt" "$OUT/private/corp-inspect.key"       "$B/pki/fw/"
cp "$OUT/pub-root.crt" "$OUT/pub-issuing.crt" "$OUT/pub-chain.pem" "$B/pki/fw/"
cp "$OUT/pub-issuing.crl.pem"                                     "$B/pki/fw/"

# web-ext: every persona's chain and key, plus what the OCSP responder needs.
for f in "$OUT"/certs/*.ext.test.fullchain.pem; do cp "$f" "$B/pki/web-ext/"; done
for f in "$OUT"/private/*.ext.test.key; do cp "$f" "$B/pki/web-ext/"; done
cp "$OUT/certs/ocsp-responder.crt" "$OUT/private/ocsp-responder.key" "$OUT/pub-issuing.crt" "$OUT/pub-chain.pem" "$B/pki/web-ext/"
mkdir -p "$B/pki/web-ext/ocsp" && cp "$OUT/pub-issuing/index.txt" "$B/pki/web-ext/ocsp/index.txt"

# ca: the issuing CA it runs, and the root it chains to. Never the root key.
cp "$OUT/corp-root.crt" "$OUT/corp-issuing.crt" "$OUT/private/corp-issuing.key" "$B/pki/ca/"

# endpoints: trust anchors only (plus the mTLS client identity on client1).
cp "$OUT/corp-root.crt"                                  "$B/pki/intranet/"
cp "$OUT/corp-root.crt" "$OUT/pub-root.crt"              "$B/pki/client1/"
cp "$OUT/certs/mtls-client.crt" "$OUT/private/mtls-client.key" "$B/pki/client1/"
cp "$OUT/pub-root.crt"                                   "$B/pki/guest1/"
cp "$OUT/corp-root.crt" "$OUT/pub-root.crt" "$OUT/pub-issuing.crt" "$B/pki/noc/"

# The pinned app ships with the SPKI hash of pinned.ext.test baked in.
PIN=$(openssl x509 -in "$OUT/certs/pinned.ext.test.crt" -noout -pubkey \
      | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
printf '{"pinned.ext.test": "%s"}\n' "$PIN" > "$B/pki/client1/pins.json"

# Public PKI repository: AIA caIssuers must be DER, not PEM.
openssl x509 -in "$OUT/pub-root.crt"    -outform DER -out "$B/publish/pub-root.crt"
openssl x509 -in "$OUT/pub-issuing.crt" -outform DER -out "$B/publish/pub-issuing.crt"
cp "$OUT/pub-root.crl" "$OUT/pub-issuing.crl" "$B/publish/"
chmod -R go-rwx "$B/pki"
echo "staged: $(find "$B/pki" -type f | wc -l) files, published: $(find "$B/publish" -type f | wc -l) files"
```

`scripts/publish_crl.sh` (tested):

```bash
#!/usr/bin/env bash
# Re-issues the Lab Public Issuing CA's CRL and publishes it where web-ext serves it.
#   publish_crl.sh           fresh CRL (nextUpdate in 7 days)
#   publish_crl.sh --stale   CRL whose nextUpdate is already in the past (scenario B04)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PKI_OUT="${PKI_OUT:-$HERE/pki/out}" SAN="DNS:unused.invalid"
CNF="$HERE/pki/openssl/ca.cnf"
if [[ "${1:-}" == "--stale" ]]; then
  openssl ca -config "$CNF" -name ca_pub_issuing -gencrl \
    -crl_lastupdate 20250101000000Z -crl_nextupdate 20250108000000Z \
    -out "$PKI_OUT/pub-issuing.crl.pem" 2>/dev/null
else
  openssl ca -config "$CNF" -name ca_pub_issuing -gencrl -out "$PKI_OUT/pub-issuing.crl.pem" 2>/dev/null
fi
openssl crl -in "$PKI_OUT/pub-issuing.crl.pem" -outform DER -out "$PKI_OUT/pub-issuing.crl"
mkdir -p "$HERE/build/publish"
cp "$PKI_OUT/pub-issuing.crl" "$HERE/build/publish/pub-issuing.crl.tmp"
mv "$HERE/build/publish/pub-issuing.crl.tmp" "$HERE/build/publish/pub-issuing.crl"   # atomic for nginx
openssl crl -in "$PKI_OUT/pub-issuing.crl.pem" -noout -crlnumber -lastupdate -nextupdate
```

`scripts/revoke.sh` (tested):

```bash
#!/usr/bin/env bash
# revoke.sh <persona> [reason]   e.g. revoke.sh victim-a.ext.test keyCompromise
# Revokes in the CA database, republishes the CRL, refreshes the OCSP responder's
# copy of the database and restarts it if the lab is running.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PKI_OUT="${PKI_OUT:-$HERE/pki/out}" SAN="DNS:unused.invalid"
NAME="${1:?usage: revoke.sh <persona> [reason]}"; REASON="${2:-keyCompromise}"
openssl ca -config "$HERE/pki/openssl/ca.cnf" -name ca_pub_issuing \
  -revoke "$PKI_OUT/certs/$NAME.crt" -crl_reason "$REASON" 2>/dev/null
"$HERE/scripts/publish_crl.sh" >/dev/null
if [[ -d "$HERE/build/pki/web-ext/ocsp" ]]; then
  cp "$PKI_OUT/pub-issuing/index.txt" "$HERE/build/pki/web-ext/ocsp/index.txt"
fi
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx clab-tlslab-web-ext; then
  docker exec clab-tlslab-web-ext /lab/node/restart-ocsp.sh
fi
echo "revoked $NAME ($REASON)"
```

`scripts/check_pki.sh` must assert, one `PASS`/`FAIL` line each:

1. `openssl verify -CAfile pub-root.crt -untrusted pub-issuing.crt -crl_check -CRLfile pub-issuing.crl.pem certs/good.ext.test.crt` is OK.
2. Same command on `revoked.ext.test.crt` fails with "certificate revoked".
3. Same on `expired.ext.test.crt` fails with "certificate has expired".
4. `-verify_hostname wronghost.ext.test` on `wronghost.ext.test.crt` fails with "hostname mismatch".
5. `incomplete.ext.test.fullchain.pem` contains exactly one certificate.
6. `selfsigned.ext.test.crt` subject equals its issuer.
7. `openssl verify -CAfile corp-root.crt corp-issuing.crt corp-inspect.crt` is OK for both.
8. `corp-issuing.crt` text contains `Permitted:` and `DNS:corp.test`.
9. `corp-inspect.crt` has `pathlen:0`.
10. `certs/ocsp-responder.crt` has `OCSP Signing` EKU and the `OCSP No Check` extension.
11. `build/publish/pub-issuing.crt` parses with `openssl x509 -inform DER` (AIA must be DER).
12. `build/pki/client1/pins.json` exists and its pin equals the SPKI SHA-256 of `pinned.ext.test.crt`.
13. No file named `*root.key` or `pub-issuing.key` exists anywhere under `build/`.

Files: `pki/openssl/ca.cnf`, `scripts/build_pki.sh`, `scripts/stage_pki.sh`, `scripts/publish_crl.sh`, `scripts/revoke.sh`, `scripts/check_pki.sh`, `tests/test_pki_build.py`.

Commands: `make pki && make pki-check && $(PY) -m pytest -m openssl`

Acceptance check: `make pki-check` prints 13 PASS and exits 0, and `pytest -m openssl` passes.

### Phase 3: Container images (5 h)

Goal: six images build reproducibly on the laptop and in CI.

`images/base/Dockerfile`:

```dockerfile
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping nftables tcpdump curl ca-certificates openssl procps netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
```

`images/fw/Dockerfile` (build context is the repo root, so it can install the package):

```dockerfile
FROM tlslab/base:latest
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends squid-openssl python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md /src/
COPY tlslab /src/tlslab
RUN python3 -m venv /opt/tlslab \
 && /opt/tlslab/bin/pip install --no-cache-dir /src \
 && ln -s /opt/tlslab/bin/tlslab /usr/local/bin/tlslab \
 && ln -s /opt/tlslab/bin/tlslab-validator /usr/local/bin/tlslab-validator
CMD ["sleep", "infinity"]
```

`images/web/Dockerfile`:

```dockerfile
FROM tlslab/base:latest
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx \
 && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default
CMD ["sleep", "infinity"]
```

`images/ca/Dockerfile`:

```dockerfile
FROM tlslab/base:latest
ARG DEBIAN_FRONTEND=noninteractive
ARG STEP_CA_VERSION=0.30.2
ARG STEP_CA_SHA256=f8e43f0f2ba1e37121b75623993ea0bece5cc3a02b73eefc16e414d41c9fec71
ARG STEP_CLI_VERSION=0.31.0
ARG STEP_CLI_SHA256=dbea61cba1854e07625d8f064d83441c7f9232edd9440bc08a78614dcc8232fc
# step-cli's postinst writes bash completion here; the directory doesn't exist in the base image.
RUN mkdir -p /usr/share/bash-completion/completions \
 && curl -fsSLo /tmp/step-ca.deb  "https://github.com/smallstep/certificates/releases/download/v${STEP_CA_VERSION}/step-ca_${STEP_CA_VERSION}-1_amd64.deb" \
 && curl -fsSLo /tmp/step-cli.deb "https://github.com/smallstep/cli/releases/download/v${STEP_CLI_VERSION}/step-cli_${STEP_CLI_VERSION}-1_amd64.deb" \
 && echo "${STEP_CA_SHA256}  /tmp/step-ca.deb"  | sha256sum -c - \
 && echo "${STEP_CLI_SHA256}  /tmp/step-cli.deb" | sha256sum -c - \
 && apt-get update && apt-get install -y --no-install-recommends /tmp/step-ca.deb /tmp/step-cli.deb \
 && rm -rf /var/lib/apt/lists/* /tmp/*.deb
CMD ["sleep", "infinity"]
```

`images/intranet/Dockerfile`: same as `ca` but installs `nginx` and only the step CLI `.deb`, and removes `/etc/nginx/sites-enabled/default`.

`images/client/Dockerfile` (build context is the repo root):

```dockerfile
FROM python:3.13-slim
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping curl openssl ca-certificates netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md /src/
COPY tlslab /src/tlslab
RUN pip install --no-cache-dir /src
CMD ["sleep", "infinity"]
```

Files: the six Dockerfiles, `.dockerignore` (exclude `pki/out`, `build`, `.venv`, `reports`, `.git`).

Commands: `make images`

Acceptance check, all must pass (put them in `make images-check` if you like):

1. `docker run --rm tlslab/fw squid -v | grep -q 'Version 6'`
2. `docker run --rm tlslab/fw squid -v | grep -q -- '--with-openssl'`
3. `docker run --rm tlslab/fw tlslab-validator --help` exits 0
4. `docker run --rm tlslab/ca step-ca version` prints `0.30.2`
5. `docker run --rm tlslab/intranet step version` prints `0.31.0`
6. `docker run --rm tlslab/client python -c 'import ssl,tlslab; assert hasattr(ssl.SSLSocket,"get_unverified_chain")'`
7. `docker run --rm tlslab/web nginx -v` prints 1.24

### Phase 4: Topology, VLANs, routing and zone firewall (8 h)

Goal: the full topology from 2.2 is up, VLANs work, the firewall enforces 2.5, and Squid is not running yet.

Tasks:

1. Write `tlslab.clab.yml` (below). Bind the common files on every node explicitly. Do not rely on kind-level binds merging with node-level binds.
2. Write `lab/common.sh` and every `start.sh`. Each start script must: wait for its interfaces, configure them, replace the eth0 default route, append `/lab/hosts`, start its service, `touch /tmp/ready`, then `exec` the long-running process.
3. Write `lab/nodes/fw/nftables.nft`. Check it with `nft -c -f` inside the fw image before deploying.
4. fw's `start.sh` runs as a plain router when `build/squid/policy.conf` doesn't exist yet. That's this phase.
5. Implement `tlslab lab wait` (polls `docker exec clab-tlslab-<node> test -f /tmp/ready` for all 8 nodes) and `tlslab lab check net` in `tlslab/labctl/`.
6. Never `docker restart` a lab node. Containerlab's veth links live in the container's network namespace and won't come back. Use `make redeploy`.

`tlslab.clab.yml`:

```yaml
name: tlslab

# Own management range and bridge, so this lab can run next to Routing-Lab-as-Code
# (172.20.21.0/24) and Containerlab's default (172.20.20.0/24).
mgmt:
  network: tlslab-mgmt
  ipv4-subnet: 172.20.23.0/24

topology:
  nodes:
    sw1:
      kind: linux
      image: tlslab/base:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/sw1:/lab/node:ro
      cmd: /lab/node/start.sh

    fw:
      kind: linux
      image: tlslab/fw:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/fw:/lab/node:ro
        - build/pki/fw:/lab/pki:ro
        - build/squid:/etc/squid/generated:ro
      sysctls:
        net.ipv4.ip_forward: 1
      env:
        CRL_URL: http://pki.ext.test/pub-issuing.crl
        CRL_SYNC_INTERVAL: "30"
      cmd: /lab/node/start.sh

    web-ext:
      kind: linux
      image: tlslab/web:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/web-ext:/lab/node:ro
        - build/pki/web-ext:/lab/pki:ro
        - build/publish:/var/www/pki:ro
      cmd: /lab/node/start.sh

    ca:
      kind: linux
      image: tlslab/ca:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/ca:/lab/node:ro
        - build/pki/ca:/lab/pki:ro
      cmd: /lab/node/start.sh

    intranet:
      kind: linux
      image: tlslab/intranet:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/intranet:/lab/node:ro
        - build/pki/intranet:/lab/pki:ro
      cmd: /lab/node/start.sh

    client1:
      kind: linux
      image: tlslab/client:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/client:/lab/node:ro
        - build/pki/client1:/lab/pki:ro
      env:
        LAB_ADDR: 10.10.10.10/24
        LAB_GW: 10.10.10.1
        LAB_TRUST: "corp-root.crt pub-root.crt"
      cmd: /lab/node/start.sh

    guest1:
      kind: linux
      image: tlslab/client:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/client:/lab/node:ro
        - build/pki/guest1:/lab/pki:ro
      env:
        LAB_ADDR: 10.20.20.10/24
        LAB_GW: 10.20.20.1
        LAB_TRUST: "pub-root.crt"
      cmd: /lab/node/start.sh

    noc:
      kind: linux
      image: tlslab/client:latest
      binds:
        - lab/hosts:/lab/hosts:ro
        - lab/common.sh:/lab/common.sh:ro
        - lab/nodes/client:/lab/node:ro
        - lab/nodes/noc:/lab/noc:ro
        - build/pki/noc:/lab/pki:ro
        - reports:/lab/reports
      env:
        LAB_ADDR: 10.30.30.40/24
        LAB_GW: 10.30.30.1
        LAB_TRUST: "corp-root.crt pub-root.crt"
      cmd: /lab/node/start.sh

  links:
    - endpoints: ["sw1:eth1", "fw:eth1"]
    - endpoints: ["sw1:eth2", "client1:eth1"]
    - endpoints: ["sw1:eth3", "guest1:eth1"]
    - endpoints: ["sw1:eth4", "ca:eth1"]
    - endpoints: ["sw1:eth5", "intranet:eth1"]
    - endpoints: ["sw1:eth6", "noc:eth1"]
    - endpoints: ["fw:eth2", "web-ext:eth1"]
```

`lab/common.sh`:

```sh
# shellcheck shell=sh
# Sourced by every node's start.sh.

wait_ifaces() {            # Containerlab adds data links after the container starts.
  for i in "$@"; do
    n=0
    until ip link show "$i" >/dev/null 2>&1; do
      n=$((n + 1)); [ "$n" -gt 240 ] && { echo "timeout waiting for $i" >&2; exit 1; }
      sleep 0.5
    done
  done
}

add_hosts() {              # The only name resolution in the lab.
  grep -q '^# tlslab hosts' /etc/hosts || { echo '# tlslab hosts' >> /etc/hosts; cat /lab/hosts >> /etc/hosts; }
}

trust_anchors() {          # trust_anchors corp-root.crt pub-root.crt
  for f in "$@"; do cp "/lab/pki/$f" "/usr/local/share/ca-certificates/${f%.crt}.crt"; done
  update-ca-certificates >/dev/null
}

ready() { touch /tmp/ready; echo "$(hostname) ready"; }
```

`lab/nodes/sw1/start.sh`:

```sh
#!/bin/sh
# sw1: one VLAN-aware Linux bridge. eth1 is the trunk to fw, eth2..eth6 are access ports.
set -eu
. /lab/common.sh
wait_ifaces eth1 eth2 eth3 eth4 eth5 eth6
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
for i in eth1 eth2 eth3 eth4 eth5 eth6; do ip link set "$i" master br0; ip link set "$i" up; done
ip link set br0 up
for v in 10 20 30; do bridge vlan add dev eth1 vid "$v"; done          # tagged trunk
bridge vlan add dev eth2 vid 10 pvid untagged                         # client1
bridge vlan add dev eth3 vid 20 pvid untagged                         # guest1
for p in eth4 eth5 eth6; do bridge vlan add dev "$p" vid 30 pvid untagged; done
ready
exec sleep infinity
```

`lab/nodes/client/start.sh` (client1, guest1, noc):

```sh
#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add "$LAB_ADDR" dev eth1
ip link set eth1 up
ip route replace default via "$LAB_GW" dev eth1     # all lab traffic crosses fw, never eth0
add_hosts
# shellcheck disable=SC2086
trust_anchors $LAB_TRUST
ready
exec sleep infinity
```

`lab/nodes/fw/start.sh`:

```sh
#!/bin/sh
# fw: VLAN gateway, zone firewall, and (from phase 7) the TLS inspecting proxy.
set -eu
. /lab/common.sh
wait_ifaces eth1 eth2
for v in 10 20 30; do ip link add link eth1 name "eth1.$v" type vlan id "$v"; done
ip addr add 10.10.10.1/24 dev eth1.10
ip addr add 10.20.20.1/24 dev eth1.20
ip addr add 10.30.30.1/24 dev eth1.30
ip addr add 203.0.113.1/24 dev eth2
for i in eth1 eth1.10 eth1.20 eth1.30 eth2; do ip link set "$i" up; done
ip route del default 2>/dev/null || true             # no path to the real internet
add_hosts
nft -f /lab/node/nftables.nft

if [ ! -f /etc/squid/generated/policy.conf ]; then
  echo "fw: build/squid/policy.conf not found, running as a plain router"
  ready
  exec sleep infinity
fi

# Squid runs as 'proxy' and can't read the root-owned 0600 key, so install copies.
install -d -o proxy -g proxy -m 750 /etc/squid/pki /var/log/squid /var/lib/squid
install -o proxy -g proxy -m 600 /lab/pki/corp-inspect.key   /etc/squid/pki/inspect.key
install -o proxy -g proxy -m 644 /lab/pki/corp-inspect.crt   /etc/squid/pki/inspect.crt
install -o proxy -g proxy -m 644 /lab/pki/pub-root.crt       /etc/squid/pki/upstream-roots.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-issuing.crt    /etc/squid/pki/foreign-intermediates.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-chain.pem      /etc/squid/pki/pub-chain.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-issuing.crl.pem /etc/squid/pki/pub-issuing.crl.pem
rm -rf /var/lib/squid/ssl_db
su -s /bin/sh proxy -c "/usr/lib/squid/security_file_certgen -c -s /var/lib/squid/ssl_db -M 16MB"
cp /lab/node/squid.conf /etc/squid/squid.conf
squid -k parse -f /etc/squid/squid.conf
/lab/node/crl-sync.sh >> /var/log/squid/crl-sync.log 2>&1 &
ready
exec squid -N -d1 -f /etc/squid/squid.conf
```

`lab/nodes/fw/nftables.nft` (not tested):

```
#!/usr/sbin/nft -f
# fw zone firewall. Zones are VLAN subinterfaces.
flush ruleset

define CORP  = "eth1.10"
define GUEST = "eth1.20"
define SVCS  = "eth1.30"
define INET  = "eth2"
define INET_NET = 203.0.113.0/24

table inet filter {
  counter guest_to_services_drop { }
  counter quic_drop { }
  counter forward_default_drop { }

  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iifname "lo" accept
    meta l4proto icmp accept
    iifname { $CORP, $GUEST } tcp dport { 3128, 3129, 3130 } accept    # explicit + intercepted
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname { $CORP, $GUEST } oifname $INET udp dport 443 counter name quic_drop drop
    iifname $GUEST oifname $SVCS counter name guest_to_services_drop drop
    iifname { $CORP, $GUEST, $SVCS } oifname $INET meta l4proto icmp accept
    iifname $CORP oifname $SVCS tcp dport { 80, 443 } accept
    iifname $CORP oifname $SVCS meta l4proto icmp accept
    iifname $SVCS oifname $INET tcp dport { 80, 443 } accept
    counter name forward_default_drop
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }
}

table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    # Transparent interception: corp and guest web traffic to the internet goes into Squid.
    iifname { $CORP, $GUEST } ip daddr $INET_NET tcp dport 443 counter redirect to :3129
    iifname { $CORP, $GUEST } ip daddr $INET_NET tcp dport 80  counter redirect to :3130
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname $INET masquerade
  }
}
```

The other start scripts (`web-ext`, `ca`, `intranet`) are written in phases 5 and 11. Until then give them a stub that configures the interface, default route and hosts, then calls `ready` and `exec sleep infinity`. Addresses and gateways come from the table in 2.3. web-ext gets no default route at all.

`tlslab lab check net` asserts, one PASS/FAIL line each:

1. sw1 `bridge -j vlan show`: eth1 has VIDs 10, 20, 30 tagged; eth2 has PVID 10 untagged; eth3 PVID 20; eth4, eth5, eth6 PVID 30.
2. fw `ip -j addr`: eth1.10, eth1.20, eth1.30 and eth2 are UP with the addresses in 2.3.
3. client1, guest1, noc, ca, intranet: default route via their gateway on eth1.
4. Ping succeeds: client1 to 10.10.10.1, client1 to 203.0.113.10, guest1 to 203.0.113.10, noc to 203.0.113.10, client1 to 10.30.30.20, intranet to 10.30.30.10 (same VLAN, no fw).
5. Ping fails: guest1 to 10.30.30.20. Then `nft -j list counter inet filter guest_to_services_drop` shows packets above 0.
6. fw `nft list ruleset` contains the `redirect to :3129` rule.
7. client1 `getent ahostsv4 good.ext.test` returns 203.0.113.10. (Not `getent hosts`: it asks for IPv6 first, misses `/etc/hosts`, and waits about 24 s on Docker's resolver, which can't reach anything once eth0 has no default route. Real clients use getaddrinfo and are answered from `/etc/hosts` at once.)

Files: `tlslab.clab.yml`, `lab/hosts`, `lab/common.sh`, `lab/nodes/*/start.sh` (stubs for web-ext, ca, intranet), `lab/nodes/fw/nftables.nft`, `tlslab/labctl/docker.py`, `tlslab/labctl/checks.py`, `tests/test_labctl_checks.py` (fake docker executor).

Commands: `make pki images && make deploy && make wait && make check-net`

Acceptance check: `make check-net` prints 7 PASS groups and exits 0. `docker exec clab-tlslab-fw nft -c -f /lab/node/nftables.nft` exits 0.

### Phase 5: The "internet": personas, PKI repository, OCSP (5 h)

Goal: web-ext serves every persona, the AIA certs and CRLs, and answers OCSP.

`lab/nodes/web-ext/start.sh`:

```sh
#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 203.0.113.10/24 dev eth1
ip link set eth1 up
ip route del default 2>/dev/null || true     # fw masquerades, so no return routes needed
add_hosts
/lab/node/restart-ocsp.sh
cp /lab/node/nginx.conf /etc/nginx/nginx.conf
nginx -t
ready
exec nginx -g 'daemon off;'
```

`lab/nodes/web-ext/restart-ocsp.sh` (tested command line):

```sh
#!/bin/sh
# (Re)start the OCSP responder. It reads index.txt once at start, so revoke.sh calls this.
pkill -f 'openssl ocsp' 2>/dev/null || true
sleep 0.5
setsid openssl ocsp -index /lab/pki/ocsp/index.txt -port 2560 \
  -rsigner /lab/pki/ocsp-responder.crt -rkey /lab/pki/ocsp-responder.key \
  -CA /lab/pki/pub-issuing.crt -ndays 1 >> /var/log/ocsp.log 2>&1 < /dev/null &
```

`lab/nodes/web-ext/nginx.conf` (the persona block pattern was tested):

```nginx
user www-data;
worker_processes 1;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log warn;
events { worker_connections 512; }

http {
  access_log /var/log/nginx/access.log;
  default_type text/plain;
  server_tokens off;

  # Unknown SNI: refuse the handshake instead of handing out a default cert.
  server { listen 443 ssl default_server; ssl_reject_handshake on; }

  # One block per persona. Repeat for: good bank pinned blocked revoked expired
  # wronghost selfsigned incomplete victim-a victim-b (11 blocks).
  server {
    listen 443 ssl;
    server_name good.ext.test;
    ssl_certificate     /lab/pki/good.ext.test.fullchain.pem;
    ssl_certificate_key /lab/pki/good.ext.test.key;
    location / { return 200 "hello from good.ext.test\n"; }
  }

  # mTLS persona: client cert required, issued by Lab Public Issuing CA 1.
  server {
    listen 443 ssl;
    server_name mtls.ext.test;
    ssl_certificate        /lab/pki/mtls.ext.test.fullchain.pem;
    ssl_certificate_key    /lab/pki/mtls.ext.test.key;
    ssl_client_certificate /lab/pki/pub-chain.pem;
    ssl_verify_client on;
    ssl_verify_depth 2;
    location / { return 200 "hello $ssl_client_s_dn from mtls.ext.test\n"; }
  }

  # Public PKI repository (AIA caIssuers and CRL distribution points).
  server {
    listen 80;
    server_name pki.ext.test;
    root /var/www/pki;
    types { application/pkix-cert crt; application/pkix-crl crl; }
  }

  # OCSP responder.
  server {
    listen 80;
    server_name ocsp.ext.test;
    location / { proxy_pass http://127.0.0.1:2560; }
  }
}
```

Implement `tlslab probe tls` now (section 4, phase 7 uses it heavily). Output is one JSON object:

```json
{"host": "good.ext.test", "port": 443, "via": "direct", "tls_version": "TLSv1.3",
 "verified": true, "verify_error": null, "verify_code": null,
 "subject_cn": "good.ext.test", "issuer_cn": "Lab Public Issuing CA 1",
 "sans": ["good.ext.test"], "serial": "0x1000", "not_after": "2027-03-07T04:00:44Z",
 "spki_sha256": "base64...", "pin_ok": null,
 "http_status": 200, "body_snippet": "hello from good.ext.test",
 "squid_block": false, "squid_tls_code": null, "error": null}
```

Probe behaviour:

1. Connect directly, or through `--proxy` with `http.client.HTTPSConnection(proxy).set_tunnel(host, port)` (tested pattern).
2. Use `ssl.create_default_context(cafile=...)` (system trust when no `--cafile`), then clear `ssl.VERIFY_X509_STRICT`. Python 3.13 sets that flag by default, and it rejects the cert on Squid 6.14's error page (no Authority Key Identifier) with verify code 85, while curl, `openssl s_client` and browsers accept it. The probe stands in for an ordinary client. On `ssl.SSLCertVerificationError` record its `verify_message` as `verify_error`, and `verify_code`, then reconnect with `CERT_NONE` and `check_hostname=False` so the presented cert can still be described.
3. Send `GET --path`, read the whole body, record the status and the first 80 bytes. Squid's block page (template `ERR_SECURE_CONNECT_FAIL`) contains the text `Failed to establish a secure connection` and the line `(TLS code: X509_V_ERR_...)`. Set `squid_block` true when the first is present and `squid_tls_code` from the regex `TLS code: ([A-Z0-9_]+)` (template read from the Squid 6.14 package, not tested end to end).
4. With `--pin-file`, compare the SPKI SHA-256 (base64) for this host and set `pin_ok`.
5. Any TLS handshake failure that isn't a verify error sets `error` and exits 1. The name is the OpenSSL reason in lower case without the alert prefix. Squid's `terminate` (S03) just closes the connection after the ClientHello, so S03 sees `"unexpected_eof_while_reading"`, not a `handshake_failure` alert.

`tlslab lab check web` runs the probe from noc directly (services zone is routed, not intercepted) with `--cafile /lab/pki/pub-root.crt` and asserts the table below. The verify codes were confirmed with Python 3.13's `ssl` module against the prototype personas.

| Host | verified | verify_code | http_status |
|---|---|---|---|
| good, bank, pinned, blocked, revoked, victim-a, victim-b | true | null | 200 |
| expired | false | 10 | n/a |
| wronghost | false | 62 (hostname mismatch) | n/a |
| selfsigned | false | 18 | n/a |
| incomplete | false | 20 | n/a |
| mtls (no client cert) | true | null | 400 |

Plus: `curl -s http://pki.ext.test/pub-issuing.crt | openssl x509 -inform DER -noout` succeeds; the CRL at `http://pki.ext.test/pub-issuing.crl` lists one serial; `openssl ocsp` from noc for good returns `good` and for revoked returns `revoked`.

Note: revoked.ext.test is `verified: true` here. Plain TLS clients don't check revocation by default. That's the point of phases 8 and 9.

Files: `lab/nodes/web-ext/*`, `tlslab/probe/tls.py`, `tests/test_probe.py` (fake sockets), checks added to `tlslab/labctl/checks.py`.

Commands: `make redeploy && make wait && make check-web`

Acceptance check: `make check-web` prints PASS for all 12 persona rows plus AIA, CRL and OCSP checks, and exits 0.

### Phase 6: Decryption policy as code (10 h)

Goal: `policy/decryption.yaml` is linted and rendered into a Squid include that matches a committed golden file, with no Docker involved.

`policy/decryption.yaml`:

```yaml
# Decryption policy for the edge proxy. First match wins, like a firewall rulebase.
# Rendered into Squid config by `tlslab policy render`.
version: 1

zones:
  corp: [10.10.10.0/24]
  guest: [10.20.20.0/24]

categories:                       # stand-in for a URL category feed
  financial-services: [bank.ext.test]
  health-and-medicine: []
  malware: [blocked.ext.test]

rules:
  - name: block-malware
    match: {category: [malware]}
    action: terminate
  - name: guest-no-decrypt
    match: {zone: [guest]}
    action: no-decrypt
    reason: Guest devices don't trust the inspection CA.
  - name: finance-privacy
    match: {category: [financial-services, health-and-medicine]}
    action: no-decrypt
    reason: Banking and health traffic is never decrypted.
  - name: pinned-apps
    match: {sni: [pinned.ext.test]}
    action: no-decrypt
    reason: The app pins the server key, so a forged cert breaks it.
  - name: client-cert-apps
    match: {sni: [mtls.ext.test]}
    action: no-decrypt
    reason: The server wants a client cert the proxy doesn't have.
  - name: decrypt-the-rest
    match: {any: true}
    action: decrypt

profile:                          # the decryption profile: the server's own certificate
  expired: block
  not_yet_valid: block
  revoked: block
  untrusted_issuer: forward-untrust
  hostname_mismatch: forward-untrust
  revocation_unknown: allow
  min_tls_version: "1.2"

revocation:
  method: crl                     # crl | ocsp | both
  validator_ttl: 60s              # cache time for OCSP answers (ocsp and both only)

trust:
  upstream_roots: /etc/squid/pki/upstream-roots.pem
  intermediate_store: /etc/squid/pki/foreign-intermediates.pem
  crl_file: /etc/squid/pki/pub-issuing.crl.pem
```

Demo policies in `policy/demos/` are copies of this file with one change each:

| File | Change |
|---|---|
| `break-pinning.yaml` | Remove the `pinned-apps` rule |
| `break-mtls.yaml` | Remove the `client-cert-apps` rule |
| `decrypt-guests.yaml` | Remove the `guest-no-decrypt` rule |
| `ocsp-only.yaml` | `revocation.method: ocsp`, `validator_ttl: 5s` |

Semantics:

1. `match` keys are ANDed. Values inside one key are ORed.
2. Allowed match keys: `zone` (zone names), `category` (category names), `sni` (hostnames; a leading `*.` means "this domain and all subdomains" and renders as Squid's leading-dot form), `any` (must be `true` and must be alone).
3. Actions: `decrypt`, `no-decrypt`, `terminate`.
4. Profile values: `expired`, `not_yet_valid`, `revoked`, `untrusted_issuer`, `hostname_mismatch` take `block`, `forward-untrust` or `allow`. `revocation_unknown` takes `allow` or `block`. `min_tls_version` is `1.0`, `1.1`, `1.2` or `1.3`.

Lint rules. Errors (`E`) make `lint` and `render` exit 3. Warnings (`W`) print but exit 0.

| Code | Check |
|---|---|
| E000 | Malformed: not YAML, a wrong type, a missing required key (`version`, `rules`, `trust`, and the trust paths the method needs), an unknown key below the top level, or text that could break out of its Squid line (a newline in `reason`, a space in a trust path) |
| E001 | Unknown top-level key |
| E002 | `version` is not 1 |
| E003 | Duplicate rule name |
| E004 | Unknown action |
| E005 | Unknown match key, `any` combined with other keys, an empty `match`, or a match key with an empty list (it would match everything) |
| E006 | Rule references an undefined zone |
| E007 | Rule references an undefined category |
| E008 | Invalid CIDR in a zone |
| E009 | Invalid hostname (RFC 1123 labels, optional leading `*.`) |
| E010 | Last rule is not a catch-all (`any: true`) |
| E011 | A rule comes after the catch-all, so it can never match |
| E012 | Unknown profile key or a value outside the allowed set |
| E013 | `revocation.method` not in `crl`, `ocsp`, `both` |
| E014 | Rule name doesn't match `^[a-z0-9][a-z0-9-]{0,40}$` |
| E015 | `validator_ttl` doesn't parse as a duration |
| W101 | A category is empty |
| W102 | A rule matches nothing (every category it references is empty). The renderer skips it with a comment |
| W103 | `profile.expired`, `revoked` or `untrusted_issuer` is `allow`. That's a dangerous setting, say why in the YAML |

Rendering rules:

1. Header: two comment lines, the source file name and the SHA-256 of the YAML bytes. No timestamps, so output is deterministic.
2. The three `at_step` ACLs.
3. One ACL per rule and match key, named `r<index>_<rule_name_with_underscores>_<key>`. Zones render as `src` with all CIDRs of the referenced zones. Categories and `sni` render as `ssl::server_name` with all hostnames, sorted and de-duplicated within the ACL.
4. `ssl_bump peek step1 all`, then one line per rule in order: `terminate` becomes `ssl_bump terminate step2 <acls>`, `no-decrypt` becomes `ssl_bump splice step2 <acls>`, `decrypt` becomes `ssl_bump stare step2 <acls>`. The catch-all uses `all`. Each line gets a comment with the rule name, action and reason.
5. `ssl_bump bump step3 all`.
6. Profile ACLs and `sslproxy_cert_error` lines in this fixed order: expired, not_yet_valid, revoked, untrusted_issuer, hostname_mismatch, revocation_unknown. `block` renders `deny`, `forward-untrust` and `allow` render `allow`. Then `sslproxy_cert_error deny all`.
7. `tls_outgoing_options min-version=<v> default-ca=off cafile=<upstream_roots>` plus ` crlfile=<crl_file>` when method is `crl` or `both`. Then `sslproxy_foreign_intermediate_certs <intermediate_store>`.
8. When method is `ocsp` or `both`: `sslcrtvalidator_program ttl=<seconds> cache=4194304 /usr/local/bin/tlslab-validator --unknown report` and `sslcrtvalidator_children 4 startup=1 idle=1 concurrency=1`.

Profile ACL definitions (tested on Squid 6.14):

| Profile key | ACL |
|---|---|
| expired | `ssl_error ssl::certHasExpired` |
| not_yet_valid | `ssl_error ssl::certNotYetValid` |
| revoked | `ssl_error X509_V_ERR_CERT_REVOKED` |
| untrusted_issuer | `ssl_error ssl::certUntrusted ssl::certSelfSigned` |
| hostname_mismatch | `ssl_error ssl::certDomainMismatch` |
| revocation_unknown | `ssl_error X509_V_ERR_UNABLE_TO_GET_CRL` |

`tests/golden/policy.conf`, the exact expected output for the default policy (this text passed `squid -k parse` on Squid 6.14, with the header hash filled in by the renderer):

```
# GENERATED by `tlslab policy render` from decryption.yaml. Do not edit by hand.
# policy sha256: <64 hex chars of the YAML file>

# TLS processing steps
acl step1 at_step SslBump1
acl step2 at_step SslBump2
acl step3 at_step SslBump3

# Rule match lists (one ACL per rule and match key; values inside a key are ORed)
acl r1_block_malware_category ssl::server_name blocked.ext.test
acl r2_guest_no_decrypt_zone src 10.20.20.0/24
acl r3_finance_privacy_category ssl::server_name bank.ext.test
acl r4_pinned_apps_sni ssl::server_name pinned.ext.test
acl r5_client_cert_apps_sni ssl::server_name mtls.ext.test

# Rulebase: first match wins. Every decision is made at step 2, once the SNI is known.
ssl_bump peek step1 all
# r1 block-malware -> terminate
ssl_bump terminate step2 r1_block_malware_category
# r2 guest-no-decrypt -> no-decrypt: Guest devices don't trust the inspection CA.
ssl_bump splice step2 r2_guest_no_decrypt_zone
# r3 finance-privacy -> no-decrypt: Banking and health traffic is never decrypted.
ssl_bump splice step2 r3_finance_privacy_category
# r4 pinned-apps -> no-decrypt: The app pins the server key, so a forged cert breaks it.
ssl_bump splice step2 r4_pinned_apps_sni
# r5 client-cert-apps -> no-decrypt: The server wants a client cert the proxy doesn't have.
ssl_bump splice step2 r5_client_cert_apps_sni
# r6 decrypt-the-rest -> decrypt
ssl_bump stare step2 all
ssl_bump bump step3 all

# Decryption profile: what to do about the server's own certificate
acl certerr_expired ssl_error ssl::certHasExpired
acl certerr_not_yet_valid ssl_error ssl::certNotYetValid
acl certerr_revoked ssl_error X509_V_ERR_CERT_REVOKED
acl certerr_untrusted_issuer ssl_error ssl::certUntrusted ssl::certSelfSigned
acl certerr_hostname_mismatch ssl_error ssl::certDomainMismatch
acl certerr_revocation_unknown ssl_error X509_V_ERR_UNABLE_TO_GET_CRL
sslproxy_cert_error deny certerr_expired
sslproxy_cert_error deny certerr_not_yet_valid
sslproxy_cert_error deny certerr_revoked
sslproxy_cert_error allow certerr_untrusted_issuer
sslproxy_cert_error allow certerr_hostname_mismatch
sslproxy_cert_error allow certerr_revocation_unknown
sslproxy_cert_error deny all

# Upstream trust and revocation (method: crl)
tls_outgoing_options min-version=1.2 default-ca=off cafile=/etc/squid/pki/upstream-roots.pem crlfile=/etc/squid/pki/pub-issuing.crl.pem
sslproxy_foreign_intermediate_certs /etc/squid/pki/foreign-intermediates.pem
```

For `ocsp-only.yaml` the last block becomes (also parse-checked):

```
# Upstream trust and revocation (method: ocsp)
tls_outgoing_options min-version=1.2 default-ca=off cafile=/etc/squid/pki/upstream-roots.pem
sslproxy_foreign_intermediate_certs /etc/squid/pki/foreign-intermediates.pem
sslcrtvalidator_program ttl=5 cache=4194304 /usr/local/bin/tlslab-validator --unknown report
sslcrtvalidator_children 4 startup=1 idle=1 concurrency=1
```

Implementation notes:

1. `policy/model.py`: frozen dataclasses (`Policy`, `Zone`, `Category`, `Rule`, `Match`, `Profile`, `Revocation`, `Trust`). `loader.py` turns YAML into the model and collects every problem with a path like `rules[3].match.sni[0]`, instead of stopping at the first. `lint.py` returns a list of `Finding(code, severity, path, message)`. `render.py` uses the Jinja2 template `templates/policy.conf.j2` with `trim_blocks` and `lstrip_blocks`.
2. Tests (`tests/test_policy_*.py`), at least 40: one per lint code (both the failing and the passing case), the golden render, each demo policy renders, `*.` wildcard renders as a leading dot, empty category skip with comment, ACL name sanitising, multiple zones OR together into one ACL, determinism (render twice, same bytes), header hash changes when the YAML changes.

Files: `policy/decryption.yaml`, `policy/demos/*.yaml`, `tlslab/policy/*`, `tests/golden/policy.conf`, `tests/test_policy_*.py`.

Commands: `make policy && make test`

Acceptance check, all three:

1. `tlslab policy lint policy/decryption.yaml` exits 0 and prints `0 errors, 1 warning (W101 health-and-medicine is empty)`.
2. `tlslab policy render policy/decryption.yaml | diff -u tests/golden/policy.conf -` shows no difference.
3. Squid accepts it: `make policy-parse` exits 0. It runs `squid -k parse` in the fw image with the include, `squid.conf`, and each `build/pki/fw` file mounted under the name fw's `start.sh` installs it as. Squid 6.14 fails the parse with `FATAL: No valid signing certificate configured` when `inspect.crt` is missing, and the names differ from `build/pki/fw`, so mounting the folder isn't enough.

### Phase 7: Squid explicit proxy and the scenario runner (6 h)

Goal: client1 and guest1 go through Squid on `proxy.corp.test:3128`, and the first six core scenarios pass.

`lab/nodes/fw/squid.conf` (parse-checked on Squid 6.14 together with the golden include):

```
# fw: base Squid config. Ports, helpers and logging live here. Everything the
# policy decides is generated into /etc/squid/generated/policy.conf.
visible_hostname fw.corp.test
shutdown_lifetime 2 seconds
cache deny all
cache_mem 16 MB
hosts_file /etc/hosts
dns_nameservers 127.0.0.1
pid_filename /var/lib/squid/squid.pid
cache_log /var/log/squid/cache.log
coredump_dir /var/lib/squid

logformat tlsinspect %ts.%03tu src=%>a status=%Ss/%03>Hs method=%rm url=%ru bump=%ssl::bump_mode sni=%ssl::>sni srv_subject="%ssl::<cert_subject" srv_issuer="%ssl::<cert_issuer" cert_errors=%ssl::<cert_errors
access_log stdio:/var/log/squid/access.log tlsinspect

# Explicit proxy: clients that point at proxy.corp.test:3128.
http_port 3128 ssl-bump tls-cert=/etc/squid/pki/inspect.crt tls-key=/etc/squid/pki/inspect.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB
# Transparent interception: nftables redirects corp and guest tcp/443 and tcp/80 here.
https_port 3129 intercept ssl-bump tls-cert=/etc/squid/pki/inspect.crt tls-key=/etc/squid/pki/inspect.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB
http_port 3130 intercept

sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/lib/squid/ssl_db -M 16MB
sslcrtd_children 8 startup=2 idle=1

acl lab_clients src 10.10.10.0/24 10.20.20.0/24
acl aia_fetch transaction_initiator certificate-fetching
acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow aia_fetch
http_access allow lab_clients
http_access deny all

include /etc/squid/generated/policy.conf
```

Why each odd line is there:

1. `dns_nameservers 127.0.0.1`: nothing listens there, so Squid can only resolve through `hosts_file`. Without it Squid would ask Docker's embedded resolver and could leak real DNS.
2. `tls-cert=` is the inspection CA only. Squid sends it along with every forged leaf, so clients that trust the corp root build the chain (tested).
3. `aia_fetch` must be allowed before `lab_clients`, or Squid's own requests for missing intermediates get `TCP_DENIED/403` (seen in the prototype).
4. The `tlsinspect` log format records the SslBump decision, the SNI, the real server cert's subject and issuer, and validation errors. Squid prints subjects in `/CN=.../O=...` form, which is why they're quoted.

Sample log lines from the prototype (use these as test fixtures in `tests/fixtures/access.sample.log`):

```
1796616130.978 src=127.0.0.1 status=NONE_NONE/200 method=CONNECT url=good.ext.test:443 bump=bump sni=good.ext.test srv_subject="/CN=good.ext.test/O=Lab Web" srv_issuer="/CN=Lab Public Issuing CA 1/O=Lab Public Trust" cert_errors=-
1796616130.979 src=127.0.0.1 status=TCP_MISS/200 method=GET url=https://good.ext.test/ bump=bump sni=good.ext.test srv_subject="/CN=good.ext.test/O=Lab Web" srv_issuer="/CN=Lab Public Issuing CA 1/O=Lab Public Trust" cert_errors=-
1796616131.474 src=127.0.0.1 status=TCP_TUNNEL/200 method=CONNECT url=mtls.ext.test:443 bump=splice sni=mtls.ext.test srv_subject="-" srv_issuer="-" cert_errors=-
1796616131.142 src=127.0.0.1 status=NONE_NONE/200 method=CONNECT url=blocked.ext.test:443 bump=terminate sni=blocked.ext.test srv_subject="-" srv_issuer="-" cert_errors=-
1796616131.286 src=127.0.0.1 status=NONE_NONE/503 method=GET url=https://revoked.ext.test/ bump=- sni=revoked.ext.test srv_subject="/CN=revoked.ext.test/O=Lab Web" srv_issuer="/CN=Lab Public Issuing CA 1/O=Lab Public Trust" cert_errors=X509_V_ERR_CERT_REVOKED@depth=0
1796616421.130 src=127.0.0.1 status=NONE_NONE/503 method=GET url=https://good.ext.test/ bump=- sni=good.ext.test srv_subject="/CN=good.ext.test/O=Lab Web" srv_issuer="/CN=Lab Public Issuing CA 1/O=Lab Public Trust" cert_errors=X509_V_ERR_CRL_HAS_EXPIRED@depth=0
1796616189.049 src=127.0.0.1 status=NONE_NONE/503 method=GET url=https://selfsigned.ext.test/ bump=- sni=selfsigned.ext.test srv_subject="/O=Nobody/CN=selfsigned.ext.test" srv_issuer="/O=Nobody/CN=selfsigned.ext.test" cert_errors=X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT@depth=0:X509_V_ERR_UNABLE_TO_GET_CRL@depth=0
1796616584.083 src=127.0.0.1 status=NONE_NONE_ABORTED/200 method=CONNECT url=revoked.ext.test:443 bump=bump sni=revoked.ext.test srv_subject="/CN=revoked.ext.test/O=Lab Web" srv_issuer="/CN=Lab Public Issuing CA 1/O=Lab Public Trust" cert_errors=X509_V_ERR_CERT_REVOKED
```

Notice: a decrypted session has a second line with the full URL (`GET https://good.ext.test/`). A spliced session only ever has the CONNECT line. Errors from OpenSSL carry `@depth=N`, errors from the validator helper don't. The squidlog parser must handle both, plus the `:`-separated error list.

The scenario runner (`tlslab/labctl/scenarios.py` loads, `runner.py` executes):

1. Loads `verify/scenarios.yaml` (schema below) and validates it.
2. For each scenario and each mode it applies to: notes the time, runs the probe on the `from` node with `docker exec clab-tlslab-<node> tlslab probe tls ...`. In `explicit` mode it adds `--proxy proxy.corp.test:3128`; in `intercept` mode it adds nothing. It adds `--client-cert/--client-key` or `--pin-file` when the scenario says so.
3. Compares the probe JSON with `expect`. Only keys present in `expect` are checked.
4. If `expect.squid` is set, reads `/var/log/squid/access.log` from fw, keeps lines newer than the start time whose `sni` equals the host, and checks `bump` (any line matches), `cert_errors_contains`, or `absent: true`.
5. Supports `steps` (probe, `host:` command on the laptop, `node:` command in a container, `apply_policy:`), `eventually: {timeout, interval, record}` to poll until the expectation holds and record how long it took, `save_as: <name>` to keep a probe result and `serial_differs_from: <name>` to compare against it, `body_contains` (checked against `body_snippet`), and `cleanup` steps that always run. Scenarios without `modes` run once with no proxy flag.
6. Writes a Markdown report: one table row per scenario and mode with PASS/FAIL, the observed values, and the recorded timings. Exits 1 if anything failed.
7. Every function takes an injected `exec(node, argv) -> (rc, stdout, stderr)`, so `tests/test_runner.py` runs the whole engine against a fake lab.

`tlslab lab policy-apply FILE`: lint, render to `build/squid/policy.conf`, then `docker exec clab-tlslab-fw squid -k reconfigure -f /etc/squid/squid.conf`, then poll `cache.log` until the reconfigure line appears (timeout 15 s).

`verify/scenarios.yaml` (complete; IDs and expectations from section 2.8):

```yaml
defaults:
  proxy: proxy.corp.test:3128

scenarios:
  - id: S01
    title: Ordinary site is decrypted
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: good.ext.test}
    expect: {verified: true, issuer_cn: Corp TLS Inspection CA, http_status: 200, squid: {bump: bump}}

  - id: S02
    title: Finance category is never decrypted
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: bank.ext.test}
    expect: {verified: true, issuer_cn: Lab Public Issuing CA 1, http_status: 200, squid: {bump: splice}}

  - id: S03
    title: Malware category is terminated
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: blocked.ext.test}
    expect: {error: unexpected_eof_while_reading, squid: {bump: terminate}}

  - id: S04
    title: Expired server cert is blocked
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: expired.ext.test}
    expect: {verified: true, http_status: 503, squid_block: true,
             squid: {cert_errors_contains: X509_V_ERR_CERT_HAS_EXPIRED}}

  - id: S05
    title: Revoked server cert is blocked
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: revoked.ext.test}
    expect: {verified: true, http_status: 503, squid_block: true,
             squid: {cert_errors_contains: X509_V_ERR_CERT_REVOKED}}

  - id: S06
    title: Self-signed server gets a forward-untrust cert
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: selfsigned.ext.test}
    expect: {verified: false, verify_code: 18, issuer_cn: selfsigned.ext.test,
             squid: {cert_errors_contains: X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT}}

  - id: S07
    title: Wrong-host server cert stays wrong after decryption
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: wronghost.ext.test}
    expect: {verified: false, verify_code: 62, issuer_cn: Corp TLS Inspection CA, squid: {bump: bump}}

  - id: S08
    title: Incomplete chain is completed by the proxy's intermediate store
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: incomplete.ext.test}
    expect: {verified: true, issuer_cn: Corp TLS Inspection CA, http_status: 200, squid: {bump: bump}}

  - id: S09
    title: Pinned app is not decrypted and its pin holds
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: pinned.ext.test, pin_file: /lab/pki/pins.json}
    expect: {pin_ok: true, squid: {bump: splice}}

  - id: S10
    title: Client-cert app is not decrypted and mTLS works
    group: core
    modes: [explicit, intercept]
    probe: {from: client1, host: mtls.ext.test,
            client_cert: /lab/pki/mtls-client.crt, client_key: /lab/pki/mtls-client.key}
    expect: {http_status: 200, body_contains: "CN=mtls-client", squid: {bump: splice}}

  - id: S11
    title: Guest traffic is not decrypted
    group: core
    modes: [explicit, intercept]
    probe: {from: guest1, host: good.ext.test}
    expect: {verified: true, issuer_cn: Lab Public Issuing CA 1, http_status: 200, squid: {bump: splice}}

  - id: S12
    title: Guest cannot reach the services zone
    group: routing
    tcp_connect: {from: guest1, host: intranet.corp.test, port: 443, timeout: 3}
    expect: {connected: false, counter_increases: guest_to_services_drop}

  - id: S13
    title: Internal site uses the corp ACME cert and is not proxied
    group: routing
    probe: {from: client1, host: intranet.corp.test, direct: true}
    expect: {verified: true, issuer_cn: Corp Issuing CA 1, http_status: 200, squid: {absent: true}}

  - id: S14
    title: QUIC (udp/443) is blocked to force TCP
    group: routing
    udp_send: {from: client1, host: 203.0.113.10, port: 443}
    expect: {counter_increases: quic_drop}

  - id: B01
    title: Decrypting a pinned app breaks it
    group: break
    modes: [explicit]
    steps:
      - apply_policy: policy/demos/break-pinning.yaml
      - probe: {from: client1, host: pinned.ext.test, pin_file: /lab/pki/pins.json}
        expect: {pin_ok: false, issuer_cn: Corp TLS Inspection CA}
    cleanup:
      - apply_policy: policy/decryption.yaml

  - id: B02
    title: Decrypting an mTLS app breaks client auth
    group: break
    modes: [explicit]
    steps:
      - apply_policy: policy/demos/break-mtls.yaml
      - probe: {from: client1, host: mtls.ext.test,
                client_cert: /lab/pki/mtls-client.crt, client_key: /lab/pki/mtls-client.key}
        expect: {http_status: 400}
    cleanup:
      - apply_policy: policy/decryption.yaml

  - id: B03
    title: Decrypting guests breaks them (they don't trust the inspection CA)
    group: break
    modes: [explicit]
    steps:
      - apply_policy: policy/demos/decrypt-guests.yaml
      - probe: {from: guest1, host: good.ext.test}
        expect: {verified: false, verify_code: 20, issuer_cn: Corp TLS Inspection CA}
    cleanup:
      - apply_policy: policy/decryption.yaml

  - id: B04
    title: A stale CRL takes down every decrypted site
    group: break
    modes: [explicit]
    steps:
      - host: scripts/publish_crl.sh --stale
      - probe: {from: client1, host: good.ext.test}
        eventually: {timeout: 90, interval: 3, record: seconds_to_outage}
        expect: {http_status: 503, squid_tls_code: X509_V_ERR_CRL_HAS_EXPIRED}
      - node: {name: noc, cmd: "tlslab scan --inventory /lab/noc/inventory.yaml"}
        scan_expect: {crl: http://pki.ext.test/pub-issuing.crl, code: CRL_STALE, severity: critical}
      - host: scripts/publish_crl.sh
      - probe: {from: client1, host: good.ext.test}
        eventually: {timeout: 90, interval: 3, record: seconds_to_recover}
        expect: {http_status: 200}
    cleanup:
      - host: scripts/publish_crl.sh

  - id: B05
    title: CRL revocation lands only after a sync cycle
    group: break
    modes: [explicit]
    steps:
      - probe: {from: client1, host: victim-a.ext.test}
        expect: {http_status: 200}
      - host: scripts/revoke.sh victim-a.ext.test
      - probe: {from: client1, host: victim-a.ext.test}
        eventually: {timeout: 120, interval: 2, record: seconds_to_block}
        expect: {http_status: 503, squid_tls_code: X509_V_ERR_CERT_REVOKED}

  - id: B06
    title: OCSP revocation lands within the validator cache TTL
    group: break
    modes: [explicit]
    steps:
      - apply_policy: policy/demos/ocsp-only.yaml
      - probe: {from: client1, host: victim-b.ext.test}
        expect: {http_status: 200}
      - host: scripts/revoke.sh victim-b.ext.test
      - probe: {from: client1, host: victim-b.ext.test}
        eventually: {timeout: 30, interval: 1, record: seconds_to_block}
        expect: {http_status: 503, squid_tls_code: X509_V_ERR_CERT_REVOKED}
    cleanup:
      - apply_policy: policy/decryption.yaml

  - id: B07
    title: Forced ACME renewal swaps the intranet cert
    group: break
    modes: [explicit]
    steps:
      - probe: {from: client1, host: intranet.corp.test, direct: true, save_as: before}
      - node: {name: intranet, cmd: "step ca renew --force --ca-url https://ca.corp.test:9000 --root /lab/pki/corp-root.crt /etc/tls/intranet.crt /etc/tls/intranet.key"}
      - node: {name: intranet, cmd: "nginx -s reload"}
      - probe: {from: client1, host: intranet.corp.test, direct: true}
        expect: {serial_differs_from: before, verified: true}

  - id: L01
    title: The renew daemon replaces the 5 minute cert by itself
    group: slow
    modes: [explicit]
    steps:
      - probe: {from: client1, host: intranet.corp.test, direct: true, save_as: before}
      - probe: {from: client1, host: intranet.corp.test, direct: true}
        eventually: {timeout: 400, interval: 10, record: seconds_to_renew}
        expect: {serial_differs_from: before, verified: true}

  - id: L02
    title: CA outage lets the cert expire, recovery needs a new ACME order
    group: slow
    modes: [explicit]
    steps:
      # step-ca is PID 1 in the ca container, so the outage cuts it off the network instead.
      - node: {name: ca, cmd: "ip link set eth1 down"}
      - probe: {from: client1, host: intranet.corp.test, direct: true, save_as: expired}
        eventually: {timeout: 420, interval: 15, record: seconds_to_expiry}
        expect: {verified: false, verify_code: 10}
      - node: {name: ca, cmd: "ip link set eth1 up && ip route replace default via 10.30.30.1 dev eth1"}
      - probe: {from: client1, host: intranet.corp.test, direct: true}
        eventually: {timeout: 180, interval: 5, record: seconds_to_recover}
        expect: {verified: true, serial_differs_from: expired}
    cleanup:
      - node: {name: ca, cmd: "ip link set eth1 up && ip route replace default via 10.30.30.1 dev eth1"}
```

Note on L02 (tested in phase 11): `deploy --reconfigure --node-filter ca,intranet` does not work on containerlab 0.77. It removed both nodes, then refused to deploy because the lab already exists, and sw1 lost its ports to them. L02 now cuts the CA off with `ip link set eth1 down` and brings it back, so nothing gets redeployed and the start.sh recovery path is part of the test.

Files: `lab/nodes/fw/squid.conf`, `verify/scenarios.yaml`, `tlslab/labctl/scenarios.py`, `tlslab/labctl/runner.py`, `tlslab/labctl/report.py`, `tlslab/squidlog/parse.py`, `tests/fixtures/access.sample.log`, `tests/test_scenarios_schema.py`, `tests/test_runner.py`, `tests/test_squidlog_parse.py`.

Commands: `make policy && make redeploy && make wait && make scenarios GROUP=core MODE=explicit ONLY=S01,S02,S03,S09,S10,S11`

Acceptance check: that command exits 0 and `reports/scenarios-core.md` shows 6 PASS rows. `tests/test_runner.py` passes with the fake lab.

### Phase 8: Decryption profile, intermediate store, CRL sync (8 h)

Goal: the proxy judges server certificates the way a decryption profile does, keeps its CRL fresh, and the stale-CRL outage is reproducible.

`lab/nodes/fw/crl-sync.sh` (the `openssl crl -CAfile` signature check was tested: exit 0 on good, 1 on wrong issuer):

```sh
#!/bin/sh
# Pulls the issuing CA's CRL, checks its signature, installs it for Squid.
URL="${CRL_URL:-http://pki.ext.test/pub-issuing.crl}"
DST=/etc/squid/pki/pub-issuing.crl.pem
while true; do
  if curl -fsS --max-time 5 "$URL" -o /tmp/crl.der \
     && openssl crl -inform DER -in /tmp/crl.der -out /tmp/crl.pem 2>/dev/null \
     && openssl crl -in /tmp/crl.pem -CAfile /etc/squid/pki/pub-chain.pem -noout 2>/dev/null; then
    if ! cmp -s /tmp/crl.pem "$DST"; then
      install -o proxy -g proxy -m 644 /tmp/crl.pem "$DST"
      squid -k reconfigure -f /etc/squid/squid.conf
      echo "$(date -u +%FT%TZ) installed CRL $(openssl crl -in "$DST" -noout -crlnumber) $(openssl crl -in "$DST" -noout -nextupdate)"
    fi
  else
    echo "$(date -u +%FT%TZ) CRL fetch or signature check failed, keeping the current CRL"
  fi
  sleep "${CRL_SYNC_INTERVAL:-30}"
done
```

Design point for the README: crl-sync installs any CRL that is correctly signed, even a stale one, because that's what the CA published. Refusing it would hide the CA's problem behind the proxy. The fix for B04 is monitoring the CRL (the scanner's `CRL_STALE` finding), not a smarter sync.

Tasks:

1. Add `crl-sync.sh`. It's started by fw's `start.sh` from phase 4.
2. Implement `apply_policy`, `host:`, `eventually` and `cleanup` in the runner if not done in phase 7.
3. Run the remaining core scenarios in explicit mode and B01 to B05.
4. Write `docs/decryption-policy.md`: the rulebase, the profile, the step 1/2/3 model, the per-error evaluation gotcha, and the AIA plus `crlfile` behaviour from section 2.9.

Files: `lab/nodes/fw/crl-sync.sh`, runner additions, `docs/decryption-policy.md`.

Commands: `make scenarios GROUP=core MODE=explicit && make scenarios GROUP=break MODE=explicit ONLY=B01,B02,B03,B04,B05`

Acceptance check: all 11 core scenarios pass in explicit mode, and B01 to B05 pass. The B04 report row shows `seconds_to_outage` and `seconds_to_recover`, and B05 shows `seconds_to_block` (anywhere up to about 35 s with a 30 s sync interval, depending on where in the sync cycle the revoke lands; 27 s on the first run).

### Phase 9: OCSP through a Squid cert validator helper (8 h)

Goal: `tlslab-validator` adds OCSP to Squid's own checks, and B06 shows revocation landing in seconds.

How the helper protocol works (from Squid's bundled reference helper `/usr/lib/squid/security_fake_certverify`, and tested with a Python prototype):

1. Squid starts the helper with `sslcrtvalidator_children ... concurrency=1`, so every request starts with a channel ID.
2. Request: one line `<channel-id> cert_validate <body-length> <body>`, where the body spans several lines and is exactly `<body-length>` bytes. Body keys: `host=`, `proto_version=`, `cipher=`, `cert_0=<PEM>` (the server's leaf), `cert_1=<PEM>` and so on (the chain Squid has), and for each error OpenSSL found `error_name_N=` and `error_cert_N=cert_M`.
3. Response: `<channel-id> OK <len> <body>\x01` when there are no errors, or `<channel-id> ERR <len> <body>\x01` with lines `error_name_N=`, `error_reason_N=`, `error_cert_N=` for every error you want Squid to act on. `len` is the body's byte length and the record ends with byte `0x01`.
4. Squid treats your list as the final word. Echo back every error Squid sent you, then add your own. Dropping one would silently whitelist it.

Helper behaviour:

1. For each request: parse, echo Squid's errors, then if `cert_0` and `cert_1` exist, OCSP-check `cert_0` at the leaf's AIA OCSP URL (plain `http://` only, no redirects, responses capped at 64 KiB) against the chain cert whose key actually signed the leaf (normally `cert_1`). A name match isn't enough: the chain comes from the server, and a look-alike issuer's key could also sign a forged OCSP answer. No issuer that verifies means status unknown.
2. `REVOKED` adds `error_name=X509_V_ERR_CERT_REVOKED`, reason `OCSP: revoked (<reason>)`.
3. `UNKNOWN`, responder unreachable, bad signature or timeout adds `X509_V_ERR_UNABLE_TO_GET_CRL` with reason `OCSP status unknown: <detail>`, so the profile's `revocation_unknown` decides. Squid only acts on error names it knows. Not sure whether Squid 6 recognises OpenSSL's OCSP-specific names (`X509_V_ERR_OCSP_CERT_UNKNOWN` and friends), so the lab reuses the CRL-unavailable name. Write that down in the README as a deliberate choice. With `--unknown ignore` nothing is added.
4. Verify the OCSP response: the responder cert must be the issuer itself or be issued directly by it with the OCSPSigning EKU, and the signature must verify. `this_update` must not be in the future and `next_update` must not be in the past (allow 5 minutes of skew).
5. Never crash on a bad request. Answer `<channel-id> BH message="..."\x01` (broken helper) and keep reading.
6. Log one line per decision to stderr. Squid copies helper stderr into `cache.log`.
7. Only stdlib plus `cryptography`. No 3.13-only syntax (fw runs Python 3.12).

Tested prototype to start from (works with Squid 6.14 and the lab PKI; split it into `protocol.py`, `ocsp.py` and `helper.py` and add the verification in point 4):

```python
#!/usr/bin/env python3
"""Prototype Squid cert validator helper: adds OCSP revocation to Squid's checks.
Protocol (concurrency=1): '<id> cert_validate <len> <body>' ... reply '<id> OK|ERR <len> <body>\\x01'."""
import sys, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

def parse(body):
    fields, certs, errors, i, lines = {}, {}, {}, 0, body.split("\n")
    while i < len(lines):
        line = lines[i]
        if line.startswith("cert_"):
            key, first = line.split("=", 1)
            pem = [first]
            while not pem[-1].startswith("-----END CERTIFICATE-----"):
                i += 1; pem.append(lines[i])
            certs[key] = x509.load_pem_x509_certificate(("\n".join(pem) + "\n").encode())
        elif line.startswith("error_name_"):
            errors.setdefault(line.split("=")[0][11:], {})["name"] = line.split("=", 1)[1]
        elif line.startswith("error_cert_"):
            errors.setdefault(line.split("=")[0][11:], {})["cert"] = line.split("=", 1)[1]
        elif "=" in line:
            k, v = line.split("=", 1); fields[k] = v
        i += 1
    return fields, certs, errors

def ocsp_status(leaf, issuer):
    aia = leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    url = next(d.access_location.value for d in aia if d.access_method == AuthorityInformationAccessOID.OCSP)
    req = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, hashes.SHA1()).build()
    http = urllib.request.Request(url, data=req.public_bytes(serialization.Encoding.DER),
                                  headers={"Content-Type": "application/ocsp-request"})
    with urllib.request.urlopen(http, timeout=3) as r:
        resp = ocsp.load_der_ocsp_response(r.read())
    return next(resp.responses).certificate_status.name

def main():
    stdin = sys.stdin.buffer
    while True:
        head = stdin.readline()
        if not head:
            return
        if not head.strip():
            continue
        chan, code, length, rest = head.decode().split(" ", 3)
        body = rest.encode()
        while len(body) < int(length):
            body += stdin.read(int(length) - len(body))
        fields, certs, errors = parse(body.decode())
        out = [(e["name"], "from squid", e.get("cert", "cert_0")) for e in errors.values()]
        try:
            if "cert_0" in certs and "cert_1" in certs and ocsp_status(certs["cert_0"], certs["cert_1"]) == "REVOKED":
                out.append(("X509_V_ERR_CERT_REVOKED", "OCSP says revoked", "cert_0"))
        except Exception as exc:  # soft-fail in the prototype
            sys.stderr.write(f"ocsp check failed: {exc}\n")
        reply = "".join(f"error_name_{i}={n}\nerror_reason_{i}={r}\nerror_cert_{i}={c}\n" for i, (n, r, c) in enumerate(out))
        sys.stdout.write(f"{chan} {'ERR' if out else 'OK'} {len(reply)} {reply}\x01")
        sys.stdout.flush()

main()
```

Known gap in the prototype: `len(reply)` counts characters, not bytes. It only matters if a reason ever contains non-ASCII. Encode and count bytes in the real version.

Tests, at least 25 (`tests/test_validator_*.py`): parse requests captured as fixtures (a request with no errors, one with two errors, a chain of three, a malformed length), response formatting (byte length, `0x01` terminator, ERR vs OK), status mapping using OCSP responses built in the test with `cryptography.x509.ocsp.OCSPResponseBuilder` (good, revoked, unknown, wrong signer, expired `next_update`), responder timeout through an injected fetcher, and the full loop through `io.BytesIO` pipes.

Files: `tlslab/validator/protocol.py`, `ocsp.py`, `helper.py`, `tests/fixtures/validator/*.txt`, `tests/test_validator_*.py`.

Commands: `make test && make images && make redeploy && make wait && make scenarios GROUP=break MODE=explicit ONLY=B06`

Acceptance check: validator tests pass, and B06 passes with `seconds_to_block` under 15. Compare it with B05's number in the report. That pair of numbers is the CRL vs OCSP story.

### Phase 10: Transparent interception and routing scenarios (6 h, not tested)

Goal: the same core scenarios pass with no proxy configured on the client, and the routing scenarios pass.

Tasks:

1. Confirm the nftables `redirect to :3129` and `:3130` rules from phase 4 are hit: `docker exec clab-tlslab-fw nft list chain ip nat prerouting` shows counters going up when you add `counter` to those rules.
2. Run the core group in intercept mode. Expect these differences and handle them in the runner, not by weakening expectations:
   1. Intercepted CONNECT lines show the destination IP in `url=` (`203.0.113.10:443`). The runner matches by `sni`, so that's fine.
   2. Squid only detects a domain mismatch at generation time for CONNECTs that carry a name (Squid's own docs say so). S07 should still fail on the client, because Squid copies the wrong SAN into the forged cert. If it doesn't, write down what you saw.
3. Implement `tcp_connect` and `udp_send` probe types plus `counter_increases` (read `nft -j list counter inet filter <name>` before and after).
4. Run the routing group.

Likely problems and fixes:

| Symptom in cache.log | Cause | Fix |
|---|---|---|
| `NF getsockopt(ORIGINAL_DST) failed` | Squid isn't in the same network namespace as the redirect, or the rule didn't match | Squid and nftables both run on fw, so check the rule counters and the interface names |
| `SECURITY ALERT: Host header forgery detected` | The Host or SNI resolves to a different IP than the one the client dialled | Make sure fw's `/etc/hosts` has the same entries as the clients |
| Clients hang on intercepted 443 | Squid isn't listening on 3129 or input chain drops it | `ss -ltnp` on fw, check the input chain allows 3129 from corp and guest |

Files: runner additions, `tests/test_runner_routing.py`.

Commands: `make scenarios GROUP=core MODE=intercept && make scenarios GROUP=routing MODE=explicit`

Acceptance check: all 11 core scenarios pass in intercept mode, and S12, S14 pass. (S13 needs phase 11.)

### Phase 11: Corp PKI with step-ca, ACME and 5 minute certs (8 h, not tested)

Goal: intranet.corp.test gets its certificate from step-ca over ACME http-01, renews itself, and recovers from a CA outage.

`lab/nodes/ca/ca.json` (keys from the step-ca configuration docs; the intermediate key is unencrypted, so no password file):

```json
{
  "root": "/lab/pki/corp-root.crt",
  "crt": "/lab/pki/corp-issuing.crt",
  "key": "/lab/pki/corp-issuing.key",
  "address": ":9000",
  "dnsNames": ["ca.corp.test"],
  "logger": {"format": "text"},
  "db": {"type": "badgerv2", "dataSource": "/var/lib/step-ca/db"},
  "authority": {
    "claims": {
      "minTLSCertDuration": "1m",
      "defaultTLSCertDuration": "5m",
      "maxTLSCertDuration": "24h",
      "disableRenewal": false,
      "allowRenewalAfterExpiry": false
    },
    "provisioners": [
      {"type": "ACME", "name": "acme"}
    ]
  },
  "tls": {"minVersion": 1.2, "maxVersion": 1.3, "renegotiation": false}
}
```

`lab/nodes/ca/start.sh`:

```sh
#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 10.30.30.10/24 dev eth1
ip link set eth1 up
ip route replace default via 10.30.30.1 dev eth1
add_hosts
mkdir -p /var/lib/step-ca
ready
exec step-ca /lab/node/ca.json
```

`lab/nodes/intranet/http.conf`:

```nginx
server {
  listen 80;
  server_name intranet.corp.test;
  location /.well-known/acme-challenge/ { root /var/www/acme; }
  location / { return 301 https://$host$request_uri; }
}
```

`lab/nodes/intranet/https.conf`:

```nginx
server {
  listen 443 ssl;
  server_name intranet.corp.test;
  ssl_certificate     /etc/tls/intranet.crt;
  ssl_certificate_key /etc/tls/intranet.key;
  location / { return 200 "hello from intranet.corp.test\n"; }
}
```

`lab/nodes/intranet/start.sh`:

```sh
#!/bin/sh
# intranet: nginx with a 5 minute cert from step-ca over ACME http-01, renewed by
# `step ca renew --daemon`. If the cert expires while the CA is down, renewal is
# impossible (allowRenewalAfterExpiry is false), so place a fresh ACME order.
set -eu
. /lab/common.sh
CA_URL=https://ca.corp.test:9000
ROOT=/lab/pki/corp-root.crt
CRT=/etc/tls/intranet.crt
KEY=/etc/tls/intranet.key

wait_ifaces eth1
ip addr add 10.30.30.20/24 dev eth1
ip link set eth1 up
ip route replace default via 10.30.30.1 dev eth1
add_hosts
trust_anchors corp-root.crt
mkdir -p /var/www/acme /etc/tls
cp /lab/node/http.conf /etc/nginx/conf.d/00-http.conf
nginx

wait_ca() { until step ca health --ca-url "$CA_URL" --root "$ROOT" >/dev/null 2>&1; do sleep 2; done; }
issue() {
  step ca certificate intranet.corp.test "$CRT" "$KEY" \
    --provisioner acme --ca-url "$CA_URL" --root "$ROOT" --webroot /var/www/acme --force
}

wait_ca
issue
cp /lab/node/https.conf /etc/nginx/conf.d/10-https.conf
nginx -s reload
ready

while true; do
  step ca renew --daemon --exec "nginx -s reload" --ca-url "$CA_URL" --root "$ROOT" "$CRT" "$KEY" &
  pid=$!
  # Watchdog: once the cert is no longer valid, the daemon can never succeed.
  while kill -0 "$pid" 2>/dev/null; do
    if ! step certificate verify "$CRT" --roots "$ROOT" >/dev/null 2>&1; then
      echo "intranet: certificate is no longer valid, stopping the renew daemon"
      kill "$pid" 2>/dev/null || true
    fi
    sleep 10
  done
  echo "intranet: waiting for the CA, then placing a new ACME order"
  wait_ca
  issue && nginx -s reload
done
```

Tasks:

1. Add the files above. Deploy and watch `docker logs clab-tlslab-ca` and `docker logs clab-tlslab-intranet`.
2. Confirm the issued cert: `docker exec clab-tlslab-intranet step certificate inspect /etc/tls/intranet.crt --short` shows issuer `Corp Issuing CA 1` and a 5 minute validity.
3. Confirm the name constraint really bites: `docker exec clab-tlslab-intranet step ca certificate bank.ext.test /tmp/x.crt /tmp/x.key --provisioner acme --ca-url https://ca.corp.test:9000 --root /lab/pki/corp-root.crt --standalone` must fail. Write down the exact error in `docs/pki.md`. (Whether step-ca refuses the order itself, or the challenge fails first because bank.ext.test resolves to the internet, is not tested. Both are a "no", but the reason is different, and the reason is the interesting part.)
4. Run S13, B07, then the slow group.

Fallbacks if reality differs (not tested):

1. If `step ca renew` rejects ACME-issued certs over mTLS, check the leaf's EKU includes clientAuth (`step certificate inspect`). If it doesn't, replace the renew daemon with a loop that calls `issue` every 3 minutes.
2. If step-ca asks for a password at start, the key is encrypted. Rebuild the PKI; `build_pki.sh` writes unencrypted keys.

Files: `lab/nodes/ca/*`, `lab/nodes/intranet/*`, `docs/pki.md`.

Commands: `make redeploy && make wait && make scenarios GROUP=routing MODE=explicit ONLY=S13 && make scenarios GROUP=break MODE=explicit ONLY=B07 && make slow`

Acceptance check: S13 and B07 pass. L01 passes with `seconds_to_renew` under 300. L02 passes, and after its cleanup S13 passes again.

### Phase 12: Certificate inventory scanner (14 h)

Goal: `tlslab scan` reports every certificate problem the lab can produce, and the result matches `verify/expected_scan.yaml` exactly.

`lab/nodes/noc/inventory.yaml`:

```yaml
defaults:
  port: 443
  warn_before: 30d
  critical_before: 7d
  max_validity: 200d          # CA/B Forum max for public TLS certs issued since 2026-03-15 (100d from 2027-03-15, 47d from 2029-03-15)

trust:
  anchors: [/lab/pki/pub-root.crt, /lab/pki/corp-root.crt]
  intermediates: []           # empty on purpose: report what a real client sees
  fetch_aia: true             # follow caIssuers to tell "incomplete" from "untrusted"

revocation:
  ocsp: true
  crl: true
  timeout: 3s

targets:
  - {host: good.ext.test, tags: [external]}
  - {host: bank.ext.test, tags: [external]}
  - {host: pinned.ext.test, tags: [external]}
  - {host: mtls.ext.test, tags: [external]}
  - {host: revoked.ext.test, tags: [external]}
  - {host: expired.ext.test, tags: [external]}
  - {host: wronghost.ext.test, tags: [external]}
  - {host: selfsigned.ext.test, tags: [external]}
  - {host: incomplete.ext.test, tags: [external]}
  - {host: intranet.corp.test, tags: [internal, short-lived], warn_before: 1m, critical_before: 30s, max_validity: 1d}
  # step-ca's own TLS cert is 24h, backdated 1 minute like everything it issues: 24h1m.
  - {host: ca.corp.test, port: 9000, tags: [internal], warn_before: 1m, critical_before: 30s, max_validity: 25h}

crls:
  - {url: http://pki.ext.test/pub-issuing.crl, issuer: /lab/pki/pub-issuing.crt, warn_before: 2d, critical_before: 12h}
  - {url: http://pki.ext.test/pub-root.crl, issuer: /lab/pki/pub-root.crt, warn_before: 7d, critical_before: 1d}
```

victim-a and victim-b are left out on purpose: whether they're revoked depends on whether the break group already ran.

Finding codes:

| Code | Default severity | Meaning |
|---|---|---|
| UNREACHABLE | high | TCP connect or TLS handshake failed |
| CERT_EXPIRED | critical | now > notAfter |
| CERT_NOT_YET_VALID | critical | now < notBefore (usually clock drift) |
| CERT_EXPIRING | medium, high under `critical_before` | Less than `warn_before` left |
| HOSTNAME_MISMATCH | critical | No SAN dNSName matches the host. No CN fallback, same as browsers |
| NO_SAN | high | No subjectAltName extension |
| SELF_SIGNED | high | Leaf's issuer is itself and its own key verifies it |
| UNTRUSTED_CHAIN | high | No path to an anchor, even with AIA and configured intermediates |
| INCOMPLETE_CHAIN | medium | Server didn't send the intermediate. The path only builds after AIA fetch or the local store |
| REVOKED | critical | OCSP or CRL says revoked |
| REVOCATION_UNKNOWN | medium | Has OCSP or CRL pointers, but neither gave an answer |
| WEAK_KEY | high | RSA under 2048 bits or EC under 256 bits, on the leaf or an intermediate |
| WEAK_SIGNATURE | high | MD5 or SHA-1 signature on the leaf or an intermediate |
| LONG_VALIDITY | low | Lifetime longer than `max_validity` |
| CRL_STALE | critical if past nextUpdate, high under `critical_before`, medium under `warn_before` | |
| CRL_BAD_SIGNATURE | critical | CRL signature doesn't verify against `issuer` |
| CRL_UNREACHABLE | high | CRL fetch failed |

Algorithm per target:

1. **Fetch** (`scan/fetch.py`): TCP connect, TLS with `CERT_NONE` and `check_hostname=False`, SNI set to the host, then `SSLSocket.get_unverified_chain()` (Python 3.13; tested, returns a list of DER `bytes`). Also record `version()`. On Python older than 3.13, raise a clear error. Failures become `UNREACHABLE`.
2. **Independent checks** on the leaf (`scan/checks.py`, pure functions): expiry, not yet valid, expiring, hostname (match SAN dNSNames, with single-label wildcard support), no SAN, self-signed, weak key, weak signature, long validity.
3. **Chain** (`scan/chain.py`), with `cryptography.x509.verification` (tested on the lab certs):
   1. Build `PolicyBuilder().store(Store(anchors)).time(t).build_server_verifier(DNSName(name))` and call `verify(leaf, intermediates)`.
   2. To judge the chain separately from time and name, use `t` = a moment inside the leaf's validity window (notBefore plus 1 second) and `name` = the leaf's first SAN.
   3. Try with the presented intermediates. If that passes, the chain is complete.
   4. If not, add AIA-fetched issuers (DER from `caIssuers`, max 3 hops, cache by URL) and the configured intermediates. If that passes, add `INCOMPLETE_CHAIN`.
   5. If it still fails, add `UNTRUSTED_CHAIN`.
   6. Keep the built path for the report and for the revocation step.
4. **Revocation** (`scan/revocation.py`), only when a path was built: issuer = path[1]. OCSP: request with SHA-1 CertID (tested), verify the responder as in phase 9, map to good, revoked or unknown. CRL: fetch the CDP URL (DER), verify the signature with the issuer, check nextUpdate, look up the serial. `REVOKED` if either says revoked; `REVOCATION_UNKNOWN` if the leaf has pointers but neither answered. Cache CRLs by URL for the run.
5. **CRLs** listed in the inventory: fetch, verify the signature, compare nextUpdate with the thresholds.

Outputs (`scan/report.py`): `scan.json`, `scan.md`, `scan.html` (Jinja2, inline CSS, no external assets). JSON shape:

```json
{
  "generated_at": "2026-12-07T12:00:00Z",
  "inventory": "/lab/noc/inventory.yaml",
  "summary": {"targets": 11, "crls": 2, "findings": {"critical": 3, "high": 3, "medium": 1, "low": 0}, "exit_code": 1},
  "targets": [
    {
      "host": "revoked.ext.test", "port": 443, "tags": ["external"], "reachable": true, "tls_version": "TLSv1.3",
      "leaf": {"subject": "O=Lab Web,CN=revoked.ext.test", "issuer": "O=Lab Public Trust,CN=Lab Public Issuing CA 1",
               "serial": "0x1006", "not_before": "2026-12-07T04:00:44Z", "not_after": "2027-03-07T04:00:44Z",
               "sans": ["revoked.ext.test"], "key": "EC P-256", "signature": "ecdsa-with-SHA256", "spki_sha256": "..."},
      "chain": {"presented": 2, "trusted": true, "completed_via": null,
                "path": ["CN=revoked.ext.test", "CN=Lab Public Issuing CA 1", "CN=Lab Public Root CA"]},
      "revocation": {"ocsp": "revoked", "crl": "revoked", "detail": "keyCompromise"},
      "findings": [{"code": "REVOKED", "severity": "critical", "message": "OCSP and CRL both report revoked (keyCompromise)"}]
    }
  ],
  "crls": [
    {"url": "http://pki.ext.test/pub-issuing.crl", "number": 4099, "this_update": "...", "next_update": "...",
     "revoked_count": 1, "findings": []}
  ]
}
```

`verify/expected_scan.yaml` (exact sets; an extra or missing code fails the check):

```yaml
targets:
  good.ext.test: []
  bank.ext.test: []
  pinned.ext.test: []
  mtls.ext.test: []
  revoked.ext.test: [REVOKED]
  expired.ext.test: [CERT_EXPIRED]
  wronghost.ext.test: [HOSTNAME_MISMATCH]
  selfsigned.ext.test: [SELF_SIGNED, UNTRUSTED_CHAIN]
  incomplete.ext.test: [INCOMPLETE_CHAIN]
  intranet.corp.test: []
  ca.corp.test:9000: []
crls:
  http://pki.ext.test/pub-issuing.crl: []
  http://pki.ext.test/pub-root.crl: []
```

One expectation was not tested when this was written: `ca.corp.test:9000`. Measured in phase 12: step-ca's own serving cert is 24 hours, backdated by 1 minute like every cert it issues, so it lives 24h1m and `max_validity: 1d` reported `LONG_VALIDITY`. The target now allows 25h. intranet's ACME cert is 6 minutes on paper for the same reason, well under its 1d. `mtls.ext.test` is safe to scan without a client cert: in the prototype the TLS handshake completed and nginx answered HTTP 400 at the HTTP layer.

Also add B04's scan check: after `scripts/publish_crl.sh --stale` and before the fresh CRL is published, the scanner must report `CRL_STALE` (critical) on `pub-issuing.crl`. Implement it as a `node:` step in B04 that runs the scanner and a `scan_expect` key in the runner.

Tests, at least 60 (`tests/test_scan_*.py`), all using a certificate factory in `tests/conftest.py` built on `cryptography` (CA, intermediate, leaf with options: dates, SANs, key type and size, missing SAN, self-signed, AIA and CDP URLs). Cover every finding code in both directions, chain classification (complete, incomplete with AIA, incomplete with store, untrusted), hostname wildcard rules (`*.a.test` matches `b.a.test`, not `a.test` or `c.b.a.test`), OCSP and CRL mapping with injected fetchers, CRL thresholds, exit codes with `--fail-on`, and golden JSON and Markdown for a fixed fake run. The SHA-1 fixture must come from OpenSSL (`cryptography` refuses to sign with SHA-1, tested): generate it once with `openssl req -x509 -newkey rsa:2048 -nodes -sha1 ...` and commit only the certificate as `tests/fixtures/sha1.crt`.

Files: `tlslab/scan/*`, `lab/nodes/noc/inventory.yaml`, `verify/expected_scan.yaml`, `tlslab/labctl/` `check-scan` command, `tests/test_scan_*.py`, `tests/fixtures/sha1.crt`.

Commands: `make test && make images && make redeploy && make wait && make scan`

Acceptance check: `make scan` exits 0, which means `tlslab lab check-scan` found exactly the expected codes for all 11 targets and 2 CRLs. `reports/scan.html` opens in a browser and shows the same findings.

### Phase 13: Decryption log report and the full lab CI (8 h)

Goal: one command and one workflow prove the whole lab, and every run leaves a readable report.

Decryption report (`tlslab report squid-log`), from the `tlsinspect` access log:

1. Parse every line (quoted values, `-` as empty, `:`-separated `cert_errors` with optional `@depth=N`).
2. A session is the CONNECT line (explicit) or the intercepted CONNECT line (transparent) for one SNI and start time. Its decision is `bump`, `splice` or `terminate`. A decrypted session that ends in a 503 with `cert_errors` is "blocked by profile". A `bump` session with allowed errors is "forward untrust".
   Measured in phase 13 against a real core run: a spliced session logs a second CONNECT (`TCP_TUNNEL/200`) when the tunnel closes, so that line joins the open session for the same client and SNI. A session the profile blocks logs `bump=stare` on its CONNECT (the step 3 bump never completes) and `bump=-` on the 503, so `stare` counts as `bump`. Squid checks the cert once per connection and serves its error page first, so a 503 with `cert_errors` after a served request starts a new session. A hostname mismatch never shows in `cert_errors` here (wronghost logs `cert_errors=-`), so wronghost counts as decrypted, not forward untrust.
3. Output `decryption.md` and `decryption.json`: totals per decision, a table per SNI (decrypted, not decrypted, terminated, blocked by profile, forward untrust), a histogram of certificate errors, and the count of decrypted HTTP requests with full URLs (the "what decryption buys you" number).
4. Tests against `tests/fixtures/access.sample.log` and a synthetic log, at least 20.

Tasks:

1. Implement the report.
2. Write `.github/workflows/lab-ci.yml` (section 5.4) and get it green.
3. Make `make all` work from a clean clone.

Files: `tlslab/squidlog/summarize.py`, `tlslab/squidlog/report.py`, `tests/test_squidlog_*.py`, `.github/workflows/lab-ci.yml`.

Commands: `make clean && make all`

Acceptance check: `make all` exits 0 on the laptop, and the `lab-ci` workflow is green on GitHub with `scenarios-core.md`, `scenarios-routing.md`, `scenarios-break.md`, `scan.html` and `decryption.md` attached as artifacts. `decryption.md` has non-zero counts for decrypted, not decrypted, terminated and blocked by profile.

### Phase 14: Docs, demo and polish (6 h)

Goal: someone who has never seen the repo can run it and understand it in ten minutes, and you can explain every piece in an interview.

Tasks:

1. Write `README.md` from the outline in section 6.1, in the same plain first-person voice as Routing-Lab-as-Code.
2. Screenshots in `docs/`: the scan HTML report, a scenario report table, and a terminal showing `openssl s_client` through the proxy with the issuer swapped (S01) next to the spliced one (S02).
3. `docs/palo-alto-mapping.md` from appendix B, checked against current PAN-OS docs, with anything you couldn't confirm marked.
4. `docs/interview-notes.md`: answer every question in appendix A in your own words, without looking.
5. Record the timings from B04, B05, B06 and L01 in the README.
6. Tag `v1.0.0`.

Files: `README.md`, `docs/*`, screenshots.

Commands: on a fresh clone in a new WSL folder: `make preflight && make venv && make all`

Acceptance check: the fresh-clone run exits 0, the `ci` and `lab-ci` badges are green, and every command in the README's "Run it" section was copied and pasted during that run without edits.

## 5. Test plan and GitHub Actions CI

### 5.1 Test layers

| Layer | What | Where | Runs in | Target |
|---|---|---|---|---|
| Unit | Policy loader, lint, render, golden | `tests/test_policy_*.py` | `ci` unit job | 40+ tests |
| Unit | Validator protocol, OCSP mapping, helper loop | `tests/test_validator_*.py` | `ci` unit job | 25+ |
| Unit | Scanner checks, chain classification, revocation, reports | `tests/test_scan_*.py` | `ci` unit job | 60+ |
| Unit | Squid log parser and decryption report | `tests/test_squidlog_*.py` | `ci` unit job | 20+ |
| Unit | Scenario schema, runner engine with a fake lab, labctl checks | `tests/test_runner*.py`, `tests/test_labctl_checks.py` | `ci` unit job | 25+ |
| Unit | Probe (fake sockets), durations, CLI | `tests/test_probe.py`, `tests/test_durations.py`, `tests/test_cli.py` | `ci` unit job | 20+ |
| Integration | PKI build with real OpenSSL | `scripts/check_pki.sh`, `tests/test_pki_build.py` (marker `openssl`) | `ci` pki job | 13 assertions + tests |
| Lab | Network, web, 22 core runs (11 x 2 modes), 3 routing, 7 break | `tlslab lab ...` | `lab-ci` | every push |
| Lab, slow | L01, L02 | `tlslab lab scenarios --group slow` | `lab-ci` nightly | nightly |

Total unit target: 190+ tests. Coverage target for `tlslab/` excluding `labctl/docker.py` and `probe/tls.py` socket code: 85%.

Test conventions:

1. No test touches the network or Docker unless it's marked `live`. Inject fetchers, executors and clocks.
2. Certificates for unit tests come from the factory in `tests/conftest.py`, created fresh per session. The only committed certificate is `tests/fixtures/sha1.crt`.
3. Golden files (`tests/golden/`) are regenerated only with `make golden`, and the diff gets reviewed in the PR.

### 5.2 Running tests locally

```
make test                       # unit tests, about 30 s
pytest -m openssl               # PKI build tests
make pki pki-check              # the 13 openssl assertions
make all                        # everything, about 15 to 20 minutes on a laptop (estimate)
```

### 5.3 `.github/workflows/ci.yml`

```yaml
name: ci

on:
  push:
    branches: ["**"]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  # Pure logic: policy, validator protocol, scan checks, log parsing, runner.
  # No Docker and no lab, so it finishes in about a minute on every push.
  unit:
    name: unit (python ${{ matrix.python-version }})
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    strategy:
      fail-fast: false
      matrix:
        python-version: ["3.12", "3.13"]
    steps:
      - uses: actions/checkout@v5

      - uses: actions/setup-python@v6
        with:
          python-version: ${{ matrix.python-version }}
          cache: pip

      - name: Install
        run: pip install -e ".[dev]"

      - name: Lint
        run: |
          ruff check .
          ruff format --check .

      - name: Unit tests
        run: pytest --cov=tlslab --cov-report=term-missing

      - name: Default policy renders to the committed golden file
        run: tlslab policy render policy/decryption.yaml | diff -u tests/golden/policy.conf -

      - name: Demo policies lint clean
        run: for f in policy/demos/*.yaml; do tlslab policy lint "$f"; done

  # The PKI scripts shell out to openssl, so they get their own job.
  pki:
    name: pki (build, stage, openssl assertions)
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v5

      - uses: actions/setup-python@v6
        with:
          python-version: "3.13"
          cache: pip

      - name: Install
        run: pip install -e ".[dev]"

      - name: Shell scripts pass shellcheck
        run: shellcheck -e SC1091 scripts/*.sh lab/common.sh lab/nodes/*/*.sh

      - name: Build and stage the PKI
        run: |
          bash scripts/build_pki.sh
          bash scripts/stage_pki.sh

      - name: openssl assertions
        run: bash scripts/check_pki.sh

      - name: PKI tests
        run: pytest -m openssl
```

### 5.4 `.github/workflows/lab-ci.yml`

```yaml
name: lab-ci

on:
  push:
    branches: ["**"]
  pull_request:
  schedule:
    # Nightly: the slow renewal and CA outage scenarios, and upstream image drift.
    - cron: "17 8 * * *"
  workflow_dispatch:
    inputs:
      slow:
        description: Run the slow scenarios (about 12 extra minutes)
        type: boolean
        default: false

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  # The real thing: build the PKI and images, stand the lab up, prove every
  # scenario in both proxy modes, scan, report, tear it down.
  lab:
    name: lab (build, deploy, prove, scan, destroy)
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v5

      - uses: actions/setup-python@v6
        with:
          python-version: "3.13"
          cache: pip

      - name: Install tlslab
        run: pip install -e .

      - name: Kernel modules the lab needs
        run: sudo modprobe -a 8021q bridge nft_ct nft_redir nft_reject_inet

      - name: Install containerlab
        run: bash -c "$(curl -sL https://get.containerlab.dev)"

      - name: Versions
        run: |
          containerlab version
          docker --version
          openssl version

      - name: Build and check the PKI
        run: make pki pki-check

      - name: Build images
        run: make images

      - name: Render the decryption policy
        run: make policy TLSLAB=tlslab

      - name: Deploy
        run: sudo containerlab deploy -t tlslab.clab.yml

      - name: Wait for every node
        run: tlslab lab wait --timeout 300

      - name: Network and web checks
        run: |
          tlslab lab check net
          tlslab lab check web

      - name: Core scenarios, explicit proxy and transparent interception
        run: make scenarios GROUP=core MODE=both TLSLAB=tlslab

      - name: Routing scenarios
        run: make scenarios GROUP=routing MODE=explicit TLSLAB=tlslab

      - name: Break scenarios
        run: make scenarios GROUP=break MODE=explicit TLSLAB=tlslab

      - name: Certificate scan
        run: make scan TLSLAB=tlslab

      - name: Slow scenarios (nightly or on request)
        if: github.event_name == 'schedule' || inputs.slow
        run: make scenarios GROUP=slow MODE=explicit TLSLAB=tlslab

      # Runs even when something above failed, so a red build still explains itself.
      - name: Decryption report
        if: always()
        run: make report TLSLAB=tlslab || true

      - name: Job summary
        if: always()
        run: |
          {
            echo "## TLS inspection lab"
            for f in reports/scenarios-*.md reports/scan.md reports/decryption.md; do
              if [ -f "$f" ]; then cat "$f"; echo; fi
            done
          } >> "$GITHUB_STEP_SUMMARY"

      - name: Diagnostics on failure
        if: failure()
        run: |
          sudo containerlab inspect -t tlslab.clab.yml || true
          for n in sw1 fw web-ext ca intranet client1 guest1 noc; do
            echo "### $n"; docker logs --tail 60 "clab-tlslab-$n" 2>&1 || true
          done
          docker exec clab-tlslab-fw nft list ruleset || true
          docker exec clab-tlslab-fw tail -n 80 /var/log/squid/cache.log || true
          docker exec clab-tlslab-fw tail -n 80 /var/log/squid/access.log || true
          docker exec clab-tlslab-fw cat /var/log/squid/crl-sync.log || true

      - name: Upload reports
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: lab-reports
          path: reports/
          if-no-files-found: ignore

      - name: Destroy
        if: always()
        run: sudo containerlab destroy -t tlslab.clab.yml --cleanup
```

Pass criteria for CI as a whole: both workflows green on `main`, and `lab-ci` green on the most recent nightly run.

## 6. README outline, demo scenarios and resume bullets

### 6.1 README outline

Write it in the same voice as Routing-Lab-as-Code: plain, first person, short paragraphs, say why decisions were made.

1. **Title and badges**: `ci`, `lab-ci`, Python 3.13, MIT.
2. **Opening paragraph**: an edge firewall that decrypts outbound TLS the way a Palo Alto does SSL Forward Proxy, two PKIs built from scratch, a scanner for the certificates that would page you at 2 a.m. Then the line about it proving itself: every push stands the lab up, runs every scenario in both proxy modes, and tears it down.
3. **The problem**: two short paragraphs. Decryption is easy to switch on and hard to run (pinning, mTLS, guests, privacy categories, what to do about bad server certs). Certs cause outages nobody monitors.
4. **Lab**: Mermaid version of the diagram in 2.2 and a short version of the table in 2.3.
5. **What it does**: one short paragraph each for the decryption policy as code, the decryption profile, revocation two ways, short-lived internal certs, the scanner, the scenarios.
6. **Run it**: the exact commands from phase 0 and `make all`. Nothing else.
7. **Scenarios**: the table from 2.8 with the last CI result.
8. **Numbers**: B04 time to outage and recovery, B05 vs B06 time to block, L01 time to renew. Real numbers from your runs.
9. **Why Squid and not a Palo Alto VM**: PAN-OS VMs are licensed and too heavy for a free runner. Link `docs/palo-alto-mapping.md`.
10. **Things that surprised me**: the real gotchas, for example AIA must be DER, a stale CRL takes down everything, `sslproxy_cert_error` is per error, Squid sends the inspection CA for you, decryption breaks pinning and mTLS in different ways. Only list what you actually hit.
11. **Repo layout**: short tree.
12. **Related projects**: Routing-Lab-as-Code, Network-Config-Compliance-Auditor, Packet_Analyzer, one line each on how they fit together.

### 6.2 Demo scenarios (five minutes, for interviews or a screen share)

With the lab running:

1. **Watch the issuer change.** Same client, two sites.

```
docker exec clab-tlslab-client1 sh -c \
  'echo | openssl s_client -proxy proxy.corp.test:3128 -connect good.ext.test:443 -servername good.ext.test 2>/dev/null | openssl x509 -noout -issuer'
docker exec clab-tlslab-client1 sh -c \
  'echo | openssl s_client -proxy proxy.corp.test:3128 -connect bank.ext.test:443 -servername bank.ext.test 2>/dev/null | openssl x509 -noout -issuer'
```

First shows `Corp TLS Inspection CA` (decrypted), second shows `Lab Public Issuing CA 1` (finance, not decrypted). Then show the Squid log: the decrypted one has a full URL line, the spliced one doesn't.

2. **Why we don't decrypt everything.** `make scenarios GROUP=break ONLY=B01` and show the pin mismatch, then the rule that prevents it.
3. **The 2 a.m. outage.** `make crl-stale`, wait 30 s, probe good.ext.test (503, `X509_V_ERR_CRL_HAS_EXPIRED`), run the scanner (`CRL_STALE` critical), `make crl-fresh`, probe again.
4. **CRL vs OCSP.** Show the B05 and B06 rows in `reports/scenarios-break.md`: seconds to block through a CRL vs through OCSP.
5. **Short-lived certs.** `watch -n 5` on the intranet cert's serial and expiry while the renew daemon replaces it.

```
watch -n 5 "docker exec clab-tlslab-client1 sh -c 'echo | openssl s_client -connect intranet.corp.test:443 -servername intranet.corp.test 2>/dev/null | openssl x509 -noout -serial -enddate'"
```

### 6.3 Resume bullets

Use these after the build, and replace every `[ ]` with your real number.

1. Built a TLS inspection lab where a Squid edge proxy decrypts, splices or blocks traffic from a YAML decryption policy and profile modeled on Palo Alto SSL Forward Proxy; CI deploys it and proves [ ] scenarios in explicit and transparent modes on every push.
2. Designed two PKIs with OpenSSL and step-ca (offline root, name-constrained issuing CA, inspection CA, 5 minute ACME certs) and enforced revocation at the proxy with CRL sync and a Python OCSP validator, cutting time to block a revoked cert from [ ] s to [ ] s.
3. Wrote a certificate inventory scanner in Python that rebuilds each server's chain and flags expired, revoked, misissued and incomplete chains plus stale CRLs, with JSON and HTML reports and [ ] unit tests.

## 7. CLAUDE.md (put this file at the repo root)

```markdown
# CLAUDE.md

TLS inspection and PKI lab. PROJECT_SPEC.md is the source of truth: build phase by
phase and don't start a phase until the previous phase's acceptance check passes.

## Commands
make venv            # Python 3.13 venv with tlslab[dev]
make lint test       # ruff + unit tests (no Docker)
make pki pki-check   # build and verify both PKIs
make images policy deploy wait
make scenarios GROUP=core MODE=both
make scan report
make destroy

## Rules
- Never commit anything under pki/out/ or build/. No private keys in the repo, ever.
- Pure logic stays I/O free and unit tested. Network, Docker and stdin/stdout live
  at the edges behind injected callables.
- tlslab/validator/ must run on Python 3.12 (fw image). The scanner needs 3.13.
- Squid config only changes through policy/*.yaml and the renderer. If you change
  rendering, run `make golden` and include the golden diff in the same commit.
- Don't `docker restart` lab nodes: links are lost. Use `make redeploy`.
- Don't touch the host's firewall or network config. All networking lives in the lab.
- Keep the repo in the WSL filesystem, not /mnt/c.
- README and docs: plain first-person voice like Routing-Lab-as-Code, short
  paragraphs, no em dashes.
- When reality disagrees with the spec, fix the code and update PROJECT_SPEC.md in
  the same commit.
```

## Appendix A: What you should be able to explain afterwards

These are my short answers. Rewrite every one in your own words in `docs/interview-notes.md`, from memory.

1. **What does a TLS-inspecting forward proxy do?** It runs two TLS sessions. It terminates the client's TLS with a certificate it forges on the fly, signed by an inspection CA the client trusts, and opens its own TLS session to the real server, where it validates the server's certificate itself. Between the two it sees plaintext.
2. **Why must clients trust the inspection CA, and how does that happen in a company?** Otherwise every decrypted site shows a certificate error. The CA (or the root above it) is pushed to managed devices by GPO or MDM. Unmanaged devices don't have it, which is why guest traffic is excluded (B03 shows what happens if you don't).
3. **Forward trust vs forward untrust?** If the real server's cert is fine, the proxy signs the forged cert with the trusted inspection CA. If the real cert is bad (self-signed, wrong host), the proxy signs with an untrusted key, so the user still gets a warning. Otherwise decryption would hide bad certs behind a trusted one. Squid calls these `signTrusted`, `signUntrusted` and `signSelf`.
4. **Why can't you decrypt certificate-pinned apps?** The app only accepts one specific server key. The forged cert has a different key, so the app refuses it (B01).
5. **Why does decryption break mTLS?** The server asks for a client certificate. The proxy is the TLS client toward the server and doesn't have the user's private key, so it can't present it (B02).
6. **What's SNI and why does policy depend on it?** The hostname in the ClientHello, sent in plaintext so the server can pick a certificate. The proxy reads it to decide before decrypting. Encrypted Client Hello hides it, and in TLS 1.3 the server certificate itself is encrypted, so a passive box can't see either. That's one reason NGFWs proxy actively and block QUIC to force TCP.
7. **Explain peek, stare, splice and bump.** Peek looks without committing and keeps the option to splice. Stare looks and commits to decrypting. Splice passes the original bytes through untouched. Bump decrypts. Decisions happen at step 2 (client SNI known) or step 3 (server cert known).
8. **How is a chain built, and what's an incomplete chain?** The client starts at the leaf, finds a cert whose subject matches the leaf's issuer and whose key verifies the signature, and repeats until it reaches a trusted root. If the server forgets to send the intermediate, browsers often fetch it from the AIA URL, but many other clients (and some NGFWs) just fail.
9. **What do basicConstraints pathlen and nameConstraints do?** pathlen 0 means the CA can issue only leaf certs, not more CAs. Name constraints limit which names a CA may sign for. The corp issuing CA can only sign `corp.test`, so a leak of its key can't produce a cert for a bank.
10. **CRL vs OCSP vs stapling?** CRL: the CA publishes a signed list of revoked serials on a schedule, clients download it. OCSP: ask the CA about one cert, get a signed answer. Stapling: the server fetches its own OCSP answer and hands it over in the handshake. CRLs are cacheable and private, OCSP is fresher but leaks who browses where and adds a network dependency. Let's Encrypt shut down its OCSP responders on 6 August 2025 and now publishes CRLs only.
11. **Soft-fail vs hard-fail?** If revocation status can't be fetched, soft-fail lets the connection through and hard-fail blocks it. Hard-fail turns your CA's availability into your availability (B04 is the hard-fail version of that).
12. **Why short-lived certs instead of revocation?** A 5 minute cert stops working on its own, so there's nothing to revoke. The cost is that issuance and renewal must be automated and the CA must stay up (L02). Public certs are heading the same way: the CA/Browser Forum's ballot SC-081v3 caps public TLS certs at 200 days from March 2026, 100 days from March 2027 and 47 days from March 2029.
13. **Walk through ACME http-01.** The client orders a cert for a name, the CA hands back a token, the client puts it at `/.well-known/acme-challenge/<token>` on port 80, the CA fetches it, and if it matches the CA issues the cert. Proof that you control the web server for that name.
14. **Why guard the inspection CA more than the issuing CA?** It can sign any name and every managed device trusts it. A stolen inspection key lets an attacker impersonate any website to every employee.
15. **Explicit proxy vs transparent interception?** Explicit: the client knows about the proxy and sends `CONNECT host:443`, so the proxy gets the hostname for free. Transparent: the firewall redirects traffic and the proxy only has the destination IP and the SNI. It also has to check that the SNI isn't lying about the destination (Squid's Host header forgery check).
16. **Why not decrypt banking and health?** Privacy and compliance. Employees have a reasonable expectation that their banking and medical data aren't logged, and many companies' policies and privacy laws back that up. NGFWs ship predefined no-decrypt categories for exactly this reason.
17. **Does HSTS stop a trusted proxy?** No. HSTS forces HTTPS but accepts any cert the client trusts, and managed clients trust the inspection CA. Pinning is what stops it.
18. **What did the stale CRL teach you?** CRLs have a nextUpdate. When it passes and the proxy is configured to require a CRL, every connection from that issuer fails. Monitoring the CRL itself matters as much as monitoring certs.
19. **What would you check first if users report cert errors after enabling decryption?** Whether the device trusts the inspection CA (is it managed?), whether the app pins, whether the site needs a client cert, whether the proxy has the intermediates, and the proxy's log for the actual validation error.
20. **How does the lab map to Palo Alto?** See appendix B.

## Appendix B: Palo Alto mapping

From my memory of PAN-OS (your Zero One experience is the better source). Check every row against current PAN-OS docs before putting this in the README.

| PAN-OS concept | Lab equivalent |
|---|---|
| Decryption policy rule, type SSL Forward Proxy | Rule with `action: decrypt` (`ssl_bump stare` then `bump`) |
| Decryption policy rule, action No Decrypt | `action: no-decrypt` (`ssl_bump splice`) |
| Blocking a URL category in Security policy | `action: terminate` (closer to a block than to a decryption setting) |
| URL categories such as financial-services | `categories:` in the YAML |
| Decryption profile: block sessions with expired certificates | `profile.expired: block` |
| Decryption profile: block sessions with untrusted issuers | `profile.untrusted_issuer: block` (lab default is forward-untrust) |
| Decryption profile: block sessions with unknown certificate status | `profile.revocation_unknown: block` |
| Forward Trust certificate | Corp TLS Inspection CA (Squid `signTrusted`) |
| Forward Untrust certificate | Squid `signUntrusted` / `signSelf` |
| Decryption exclusions (predefined and custom) | The `pinned-apps` and `client-cert-apps` rules |
| Certificate revocation checking (CRL and OCSP) | `revocation.method` with crl-sync and `tlslab-validator` |
| Decryption log | `tlsinspect` access log plus `tlslab report` |
| Source zone in a decryption rule | `zones:` plus `match: {zone: ...}` |

## Appendix C: Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `modprobe: FATAL: Module 8021q not found` on WSL | Old WSL without loadable modules | `wsl --update` from PowerShell, then `wsl --shutdown` |
| Containerlab can't create links, or very slow I/O | Repo under `/mnt/c` | Move it to `~/code/` |
| Weird Docker networking on WSL | Docker Desktop and Docker Engine both installed | Use Docker Engine inside WSL only (inferred recommendation; Containerlab's Windows docs cover both) |
| Valid certs show "not yet valid" | WSL clock drifted after the laptop slept | `wsl --shutdown` and reopen, or `sudo hwclock -s` |
| Node lost its interfaces after a restart | `docker restart` on a Containerlab node | `make redeploy` |
| Nodes serve old certs or files vanish after `make pki` | `stage_pki.sh` deletes and recreates `build/pki` and `build/publish`, so running nodes keep the deleted bind-mount directories | `make redeploy` after every `make pki` or `make stage` |
| Squid won't start: `Permission denied` on the key | The 0600 key is owned by root | fw's `start.sh` must `install -o proxy` the key (phase 4 script) |
| Every decrypted site gives 503 with `X509_V_ERR_CRL_HAS_EXPIRED` | Stale CRL (B04, on purpose or not) | `make crl-fresh`, check `crl-sync.log` |
| Self-signed site gives 503 instead of a forward-untrust cert | `X509_V_ERR_UNABLE_TO_GET_CRL` is denied | Set `profile.revocation_unknown: allow` (section 2.9) |
| `TCP_DENIED/403` for `http://pki.ext.test/...` in access.log | AIA fetch blocked by `http_access` | Keep `http_access allow aia_fetch` above `deny all` |
| Incomplete chain still fails with `X509_V_ERR_KEYUSAGE_NO_CRL_SIGN` | AIA fetch plus `crlfile` (seen in prototype, cause unknown) | Keep `sslproxy_foreign_intermediate_certs` |
| Intercepted HTTPS hangs | Redirect not matching, or input chain drops 3129 | Add `counter` to the nat rules, check `ss -ltnp` on fw |
| `Host header forgery detected` | Client and fw resolve names differently | Same `/lab/hosts` on every node |
| step-ca exits asking for a password | Encrypted intermediate key | Rebuild the PKI with `build_pki.sh` (unencrypted keys) |
| ACME challenge fails with 404 | nginx not serving `/var/www/acme`, or wrong `--webroot` | Check `http.conf` location block and the path in `start.sh` |
| `reports/` files owned by root | noc writes them through the bind mount | `sudo chown -R $USER reports` (or pass your UID into the container) |

## Appendix D: Sources

Tooling and standards this spec relies on:

1. Containerlab on Windows (WSL): https://containerlab.dev/windows/
2. Containerlab node properties: https://containerlab.dev/manual/nodes/
3. WSL kernel config checked for this spec (6.6.107.1): https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.6.y/arch/x86/configs/config-wsl
4. WSL 2.3.11 moves to kernel 6.6 with loadable modules: https://www.phoronix.com/news/Microsoft-WSL-2.3.11
5. Squid `ssl_bump` and peek and splice: https://www.squid-cache.org/Doc/config/ssl_bump and https://wiki.squid-cache.org/Features/SslPeekAndSplice
6. Squid 6.14 directive docs: the commented `/etc/squid/squid.conf` shipped in Ubuntu's `squid-openssl` package (used for `sslcrtvalidator_program`, `sslproxy_cert_sign`, `sslproxy_cert_error`, `tls_outgoing_options`, log format codes)
7. Squid cert validator protocol: the reference helper `/usr/lib/squid/security_fake_certverify` in the same package
8. step-ca configuration: https://smallstep.com/docs/step-ca/configuration/
9. step CLI `ca certificate` (ACME, `--webroot`): https://smallstep.com/docs/step-cli/reference/ca/certificate/
10. step CLI `ca renew` (`--daemon`, `--exec`, mTLS renewal): https://smallstep.com/docs/step-cli/reference/ca/renew/
11. step-ca and step CLI releases: https://github.com/smallstep/certificates/releases/tag/v0.30.2 and https://github.com/smallstep/cli/releases/tag/v0.31.0
12. Let's Encrypt ending OCSP: https://letsencrypt.org/2024/12/05/ending-ocsp/ and https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html
13. CA/Browser Forum ballot SC-081v3 (200, 100, 47 day schedule): https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/ and https://www.digicert.com/blog/1-year-tls-ssl-certificates-are-here-what-now
14. Cisco 350-401 ENCOR v1.2 topics (GRE and IPsec, AAA, no PKI by name): https://learningcontent.cisco.com/documents/marketing/exam-topics/350-401-ENCORE-v1.2.pdf
15. Cisco 350-701 SCOR v2.0 topics (1.5 PKI, SSL, TLS; 6.3 802.1X; 6.4 CoA): https://learningcontent.cisco.com/documents/marketing/exam-topics/350-701-SCOR-v2.0.pdf
16. RFC 5280 (X.509 and CRLs), RFC 6960 (OCSP), RFC 8555 (ACME), RFC 5737 (TEST-NET addresses), RFC 2606 (`.test`)
