# Palo Alto mapping

The lab runs Squid because a PAN-OS VM needs a license and won't fit on a free GitHub runner. The ideas carry over, though. This page maps what the lab does to the PAN-OS feature that does the same job for SSL Forward Proxy.

I checked every row against Palo Alto's docs in December 2026, mostly the PAN-OS 11.1 admin guide and the 12.2 web interface help. The last column says which source backs it up, or that I couldn't confirm it.

| PAN-OS | Lab | Checked |
|---|---|---|
| Decryption policy rule, Action Decrypt, Type SSL Forward Proxy | `action: decrypt`, rendered as `ssl_bump stare` then `bump` | Yes [1] |
| Decryption policy rule, Action No Decrypt | `action: no-decrypt`, rendered as `ssl_bump splice` | Yes [2] |
| URL categories in a decryption rule, e.g. `financial-services` and `health-and-medicine` | `categories:` in the YAML, used by the `finance-privacy` rule | Yes [2] |
| Blocking a URL category | `action: terminate` (`ssl_bump terminate`), the `block-malware` rule | Not confirmed. PAN-OS has no terminate action in decryption policy. Blocking belongs to Security policy and URL Filtering |
| Source zone in a decryption rule | `zones:` plus `match: {zone: ...}`, the `guest-no-decrypt` rule | Not checked against a page |
| Forward Trust certificate | Corp TLS Inspection CA (Squid's `signTrusted`) | Yes [1] |
| Forward Untrust certificate | Squid's `signUntrusted` and `signSelf` | Yes [1] |
| Decryption profile: Block sessions with expired certificates | `profile.expired: block` | Yes [3] |
| Decryption profile: Block sessions with untrusted issuers | `profile.untrusted_issuer`, lab default `forward-untrust` | Yes [3] |
| Decryption profile: Block sessions with unknown certificate status | `profile.revocation_unknown: block` | Yes [3] |
| Decryption profile: Block sessions on the certificate status check timeout | No separate switch. A validator timeout counts as unknown, so `revocation_unknown` decides | Yes [3] |
| Decryption profile: Block sessions on SNI mismatch with Server Certificate (SAN/CN) | No equivalent. Squid copies the server's names into the forged cert, so the client's own hostname check fails instead (S07) | Yes [3] |
| Decryption profile: Automatically Fetch Intermediate Certificates | Squid's AIA fetch, plus the preloaded `sslproxy_foreign_intermediate_certs` store | Yes [3] |
| Decryption profile: Block sessions with client authentication | The `client-cert-apps` no-decrypt rule. B02 shows what happens if you decrypt anyway | Yes [3] |
| Predefined and custom SSL Decryption Exclusion lists | The `pinned-apps` and `client-cert-apps` rules | Yes [4] |
| Decryption Certificate Revocation Settings (CRL and OCSP) | `revocation.method: crl`, `ocsp` or `both`, with `crl-sync.sh` and `tlslab-validator` | Yes [5] |
| Decryption log (Monitor > Logs > Decryption) | The `tlsinspect` access log and `tlslab report squid-log` | Yes [6] |

## Where the lab differs

**Exclusions live in two places on PAN-OS.** Palo Alto keeps sites that break for technical reasons (pinning, client certs) on the SSL Decryption Exclusion list, and sites you choose not to decrypt for privacy or legal reasons in decryption policy as No Decrypt rules [4]. The lab puts both in one rulebase, so `pinned-apps` and `finance-privacy` look the same in the YAML even though PAN-OS would file them differently.

**`both` means something different.** With CRL and OCSP both on, PAN-OS tries OCSP first and only falls back to the CRL when the responder can't be reached [5]. In the lab, `both` runs the two checks side by side: Squid applies the CRL and the validator asks OCSP, and either one can block.

**Timeouts.** PAN-OS has an OCSP receive timeout (1 to 60 seconds, default 5), a CRL receive timeout, and an overall certificate status timeout [5]. The lab has one knob, the validator's `--timeout`, default 3 seconds.

**One inspection CA per firewall.** Palo Alto recommends a Forward Trust CA signed by the enterprise CA, and a separate one per firewall so the user's error message tells you which firewall the traffic crossed [1]. The lab follows the first part: the inspection CA is a subordinate of Corp Root CA, so nothing new gets pushed to clients. There's only one firewall, so the second part doesn't come up.

**Forward Untrust never goes on clients.** Palo Alto says not to install the Forward Untrust certificate on client systems [1]. That's the whole point of it, and it's why S06 and S07 still fail verification after decryption.

## Sources

1. Configure SSL Forward Proxy: https://docs.paloaltonetworks.com/network-security/decryption/administration/enabling-decryption/configure-ssl-forward-proxy/configure-ssl-forward-proxy-pan-os
2. Exclude Traffic from Decryption for Business, Legal, or Regulatory Reasons: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/decryption/decryption-exclusions/create-a-policy-based-decryption-exclusion
3. Decryption profile, Settings to Control Decrypted Traffic (12.2 web interface help): https://docs.paloaltonetworks.com/ngfw/help/12-2/objects/objects-decryption-profile/settings-to-control-decrypted-ssl-traffic
4. Palo Alto Networks Predefined Decryption Exclusions: https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-exclusions/palo-alto-networks-predefined-decryption-exclusions
5. Configure Revocation Status Verification of Certificates Used for SSL/TLS Decryption: https://docs.paloaltonetworks.com/ngfw/help/12-2/verify-revocation-status-certificates-ssl-tls-decryption-pan-os
6. Decryption Logs and Other Monitoring Tools: https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/decryption/troubleshoot-and-monitor-decryption/decryption-logs
