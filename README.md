# PKI and TLS Inspection Lab

[![ci](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/ci.yml/badge.svg)](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/ci.yml)
[![lab-ci](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/lab-ci.yml/badge.svg)](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/lab-ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue)
![MIT](https://img.shields.io/badge/license-MIT-green)

An edge firewall that decrypts outbound TLS the way a Palo Alto does SSL Forward Proxy, two PKIs I built from scratch, and a scanner for the certificates that would page you at 2 a.m.

It proves itself. Every push to GitHub builds both PKIs and the images, stands the lab up, runs every scenario through the explicit proxy and again with transparent interception, scans every certificate, writes a decryption report, and tears it all down. A green `lab-ci` badge means all of that passed.

![openssl s_client through the proxy: good.ext.test shows the inspection CA as issuer, bank.ext.test shows the real one](docs/img/terminal.png)

Same client, same proxy, two sites. good.ext.test gets decrypted, so the issuer is my inspection CA. bank.ext.test is in the financial-services category, so Squid passes it through untouched and the client sees the real issuer.

## The problem

Decryption is easy to switch on and hard to run. Pinned apps refuse the forged cert. Servers that want a client cert can't get one through the proxy. Guest devices don't trust the inspection CA, and nobody wants their banking logged. On top of that, the proxy has to decide what to do when the server's own cert is expired, revoked or self-signed. Getting those exclusions and checks right is the actual job.

Certificates also cause outages nobody monitors: an expired cert, a missing intermediate, a CRL nobody refreshed, a renewal job that died weeks ago. Usually someone finds out when their phone rings.

## Lab

```mermaid
graph TB
    web["<b>web-ext</b> 203.0.113.10<br/>12 cert personas, CRLs, OCSP"]
    fw["<b>fw</b> nftables + Squid 6.14<br/>explicit :3128, intercept :3129"]
    sw1["<b>sw1</b> Linux bridge, VLAN 10/20/30"]
    client1["<b>client1</b> 10.10.10.10<br/>corp, managed"]
    guest1["<b>guest1</b> 10.20.20.10<br/>guest, unmanaged"]
    ca["<b>ca</b> 10.30.30.10<br/>step-ca, ACME"]
    intranet["<b>intranet</b> 10.30.30.20<br/>nginx, 5 minute certs"]
    noc["<b>noc</b> 10.30.30.40<br/>cert scanner"]
    web ---|"203.0.113.0/24"| fw
    fw ---|"802.1Q trunk"| sw1
    sw1 ---|"VLAN 10"| client1
    sw1 ---|"VLAN 20"| guest1
    sw1 ---|"VLAN 30"| ca
    sw1 ---|"VLAN 30"| intranet
    sw1 ---|"VLAN 30"| noc
```

| Node | Zone | Role |
|---|---|---|
| fw | all three, plus the internet edge | Zone firewall, NAT, and Squid in explicit and transparent mode |
| web-ext | internet | The "internet": good, expired, revoked, self-signed, wrong host, incomplete chain, pinned, mTLS and more |
| client1 | corp (VLAN 10) | Managed laptop, trusts Corp Root CA |
| guest1 | guest (VLAN 20) | Unmanaged device, public roots only |
| ca | services (VLAN 30) | Corp Issuing CA 1 in step-ca |
| intranet | services (VLAN 30) | Internal web app with 5 minute ACME certs |
| noc | services (VLAN 30) | Runs the certificate scanner |

Every name resolves to a lab address through one static hosts file. 203.0.113.0/24 is TEST-NET-3 and `.test` is reserved, so nothing in here can collide with the real internet. There's no OSPF or BGP on purpose. Routing is [Routing-Lab-as-Code](https://github.com/hanksqt/Routing-Lab-as-Code)'s job.

## What it does

**Decryption policy as code.** The rulebase is YAML in [policy/decryption.yaml](policy/decryption.yaml): terminate malware, don't decrypt guests, finance, pinned apps or client-cert apps, decrypt the rest. `tlslab policy lint` catches shadowed rules and bad references, and `tlslab policy render` turns it into Squid's `ssl_bump` config. Squid's config only changes through that renderer, and a golden file test catches any change in what it renders.

**Decryption profile.** This decides what happens when the real server's cert is bad. Expired and revoked get a Squid error page. Self-signed and untrusted issuers get forward untrust: Squid signs the forged cert with an untrusted key, so the user still sees a warning instead of a clean padlock over a broken site. More in [docs/decryption-policy.md](docs/decryption-policy.md).

**Revocation two ways.** For CRLs, a sync job on fw fetches the issuing CA's CRL every 30 seconds, checks the signature, and reloads Squid when it changes. For OCSP, Squid hands every server cert to `tlslab-validator`, a helper I wrote in Python that asks the responder, verifies the signed answer, and adds a revoked error when it should. B05 and B06 time one against the other.

**Short-lived internal certs.** The corp side runs step-ca with ACME. intranet gets a 5 minute cert over http-01, and `step ca renew --daemon` replaces it before it runs out. The issuing CA is name constrained to `corp.test`, so even a leaked key can't sign for a bank. More in [docs/pki.md](docs/pki.md).

**The scanner.** `tlslab scan` reads an inventory, pulls each server's raw chain, rebuilds the path to a trusted root, asks OCSP and the CRL, and checks the CRLs themselves for staleness. It writes JSON, Markdown and HTML, and CI compares the findings to [verify/expected_scan.yaml](verify/expected_scan.yaml) as exact sets, so a missing finding fails the build just like an extra one.

![Scanner HTML report: findings per target, chains and CRLs](docs/img/scan.png)

**The scenarios.** [verify/scenarios.yaml](verify/scenarios.yaml) is the contract. Each scenario probes from a client node, checks what the client saw, and checks the matching line in Squid's log. The break scenarios change the policy or the PKI on purpose and always put it back. After a run, `tlslab report squid-log` counts what Squid did: decrypted, not decrypted, terminated, blocked by the profile.

## Run it

You need WSL2 or Linux with Docker Engine, containerlab, uv and openssl. `make preflight` checks all of it and tells you what's missing.

```bash
git clone https://github.com/hanksqt/PKI-and-TLS-Inspection.git
cd PKI-and-TLS-Inspection
make preflight
make venv
make all
```

## Scenarios

Core scenarios run twice, once through the explicit proxy and once with transparent interception.

| ID | What | Expected |
|---|---|---|
| S01 | client1 to good.ext.test | Decrypted, issuer is Corp TLS Inspection CA |
| S02 | client1 to bank.ext.test | Not decrypted (finance), real issuer |
| S03 | client1 to blocked.ext.test | Terminated (malware), handshake fails |
| S04 | client1 to expired.ext.test | 503, `X509_V_ERR_CERT_HAS_EXPIRED` |
| S05 | client1 to revoked.ext.test | 503, `X509_V_ERR_CERT_REVOKED` |
| S06 | client1 to selfsigned.ext.test | Forward untrust, client verify fails |
| S07 | client1 to wronghost.ext.test | Forward untrust, client hostname check fails |
| S08 | client1 to incomplete.ext.test | 200, the proxy completes the chain |
| S09 | client1 to pinned.ext.test | Not decrypted, pin holds |
| S10 | client1 to mtls.ext.test | Not decrypted, server sees `CN=mtls-client` |
| S11 | guest1 to good.ext.test | Not decrypted (guest zone), real issuer |
| S12 | guest1 to intranet:443 | Dropped by the zone firewall |
| S13 | client1 to intranet | 200 from Corp Issuing CA 1, not proxied |
| S14 | client1, UDP 443 | QUIC dropped |
| B01 | Decrypt the pinned app | Pin mismatch |
| B02 | Decrypt the mTLS app | 400 from nginx, the proxy has no client cert to send |
| B03 | Decrypt guests | guest1 can't verify the forged cert |
| B04 | Publish a stale CRL | Every decrypted site gets a 503, scanner reports `CRL_STALE` critical, fresh CRL recovers it |
| B05 | Revoke a cert, CRL mode | Blocked after the next sync |
| B06 | Revoke a cert, OCSP mode | Blocked within the validator's cache TTL |
| B07 | Force an ACME renewal | intranet serves a new serial |
| L01 | Wait | The renew daemon replaces the 5 minute cert by itself |
| L02 | Cut the CA off the network | intranet's cert expires, then recovers when the CA is back |

Last `lab-ci` run on 7 December 2026: core 22/22 (11 scenarios, both modes), routing 3/3, break 7/7. L01 and L02 take about 12 minutes, so they only run nightly or on request. Both passed on my laptop.

![Scenario report for the core group: 22 passed](docs/img/scenarios.png)

## Numbers

All from real runs, on my laptop (WSL2) and on a GitHub runner.

| Scenario | Measured | Laptop | CI |
|---|---|---|---|
| B04 | Stale CRL published to first 503 | 23 s, 29.6 s | 0.3 s |
| B04 | Fresh CRL published to recovery | 29.6 s | 29.7 s |
| B05 | Revoke to block through the CRL | 27 s, 29.5 s | 29.7 s |
| B06 | Revoke to block through OCSP | 6.4 s, 6.5 s | 5.3 s |
| L01 | Renew daemon replaces the 5 minute cert | 144 s | nightly |
| L02 | CA offline until the cert expires, then back online until recovery | 305 s, 16 s | nightly |

The CRL numbers are mostly the sync interval. crl-sync runs every 30 seconds, so a new CRL lands anywhere from right away to 30 seconds later, which is how B04 took 0.3 s on CI and 29.6 s on my laptop. OCSP has no schedule to wait for. It's bounded by the validator's 5 second cache in the demo policy.

## Why Squid and not a Palo Alto VM

I've worked on Palo Alto firewalls, so I modeled the policy and profile on PAN-OS SSL Forward Proxy. But a PAN-OS VM needs a license and is far too heavy for a free GitHub runner, and the whole point here is that the lab deploys and proves itself on every push.

Squid 6 does the same core job. It peeks at the ClientHello, decides on the SNI, forges a cert from an inspection CA, and validates the real server's cert itself. [docs/palo-alto-mapping.md](docs/palo-alto-mapping.md) maps every piece to its PAN-OS equivalent, checked against current Palo Alto docs, including the places they differ.

## Things that surprised me

**A stale CRL takes down everything.** With a CRL loaded, Squid is hard-fail. When the issuing CA's CRL passed its nextUpdate, every decrypted site that CA signed got a 503 with `X509_V_ERR_CRL_HAS_EXPIRED`, not just the revoked one. That's B04, and it's why the scanner checks the CRLs themselves.

**`sslproxy_cert_error` is decided per error.** I set self-signed certs to forward untrust and still got a 503. With a CRL file loaded, OpenSSL also wants a CRL for the self-signed cert's issuer, which is itself, so the site picked up a second error, `X509_V_ERR_UNABLE_TO_GET_CRL`, and that one was denied. Every error on a session has to be allowed.

**AIA has to be DER.** Squid's AIA fetch failed silently while the caIssuers URL served PEM. Serving DER fixed it.

**Squid sends the inspection CA for you.** `tls-cert=` takes the inspection CA alone, and Squid sends it along with every forged cert. Adding the root there just wastes bytes on every handshake.

**Pinning and mTLS break in different places.** Decrypt a pinned app and the client refuses the forged key (B01). Decrypt an mTLS app and the request still reaches the server, which answers 400 because the proxy had no client cert to present (B02).

**Python 3.13 is stricter than curl.** It turned on `VERIFY_X509_STRICT` by default, which rejects the certs Squid forges for its error pages because they have no Authority Key Identifier. Curl and browsers accept them, so the probe clears that flag to behave like a normal client.

**step-ca backdates by a minute.** A 5 minute cert really lives 6, and step-ca's own 24 hour TLS cert lives 24 hours and 1 minute, which tripped my scanner's 1 day limit the first time I ran it.

**step-ca is PID 1.** My first plan for L02 was to kill it, which just stops the container. Containerlab can't redeploy part of a running lab either, so the scenario takes the CA's link down instead.

## Layout

```
tlslab.clab.yml          containerlab topology
policy/                  decryption policy and the demo policies the break scenarios apply
lab/nodes/<node>/        start scripts and configs, mounted into each node
images/                  Dockerfiles for the six node images
scripts/                 build, stage and check both PKIs, publish CRLs, revoke
tlslab/
  policy/                YAML model, lint, render to Squid config
  validator/             Squid cert validator helper, OCSP client
  scan/                  certificate inventory scanner
  squidlog/              access log parser and decryption report
  probe/                 TLS probe used by the scenarios
  labctl/                scenario runner, lab checks, docker exec
verify/                  scenarios and the scanner's expected findings
tests/                   about 600 unit tests, no lab needed
docs/                    decryption policy, PKI, Palo Alto mapping, demo
```

The spec I built this from, phase by phase, is [PROJECT_SPEC.md](PROJECT_SPEC.md). There's a five minute walkthrough in [docs/demo.md](docs/demo.md).

## Related projects

- [Routing-Lab-as-Code](https://github.com/hanksqt/Routing-Lab-as-Code): OSPF and BGP in containerlab with failover tests. Same idea of a lab that proves itself in CI, applied to routing.
- [Network-Config-Compliance-Auditor](https://github.com/hanksqt/Network-Config-Compliance-Auditor): audits device configs against golden baselines. This repo's policy renderer gets the same golden file treatment.
- [Packet_Analyzer](https://github.com/hanksqt/Packet_Analyzer): decodes Ethernet through TCP and UDP by hand. This lab works one layer up, on the TLS handshake riding in those TCP segments.
