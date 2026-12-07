# Certificate inventory scan

Generated 2026-12-07T12:00:00Z from `/lab/noc/inventory.yaml`. 4 targets, 1 CRLs. Findings: 2 critical, 1 high, 1 medium, 0 low. Exit code 1 (fail on low).

## Targets

| Target | Findings | Issuer | Expires | Chain |
|---|---|---|---|---|
| good.ext.test | none | O=Lab Public Trust,CN=Lab Public Issuing CA 1 | 2027-03-07T04:00:44Z | trusted |
| revoked.ext.test | REVOKED (critical) | O=Lab Public Trust,CN=Lab Public Issuing CA 1 | 2027-03-07T04:00:44Z | trusted |
| incomplete.ext.test | INCOMPLETE_CHAIN (medium) | O=Lab Public Trust,CN=Lab Public Issuing CA 1 | 2027-03-07T04:00:44Z | via aia |
| ca.corp.test:9000 | UNREACHABLE (high) | - | - | - |

## CRLs

| CRL | Findings | Number | Next update | Revoked |
|---|---|---|---|---|
| http://pki.ext.test/pub-issuing.crl | CRL_STALE (critical) | 4099 | 2026-12-07T10:00:44Z | 1 |

## Details

- **revoked.ext.test** REVOKED (critical): OCSP and CRL both report revoked (keyCompromise)
- **incomplete.ext.test** INCOMPLETE_CHAIN (medium): the server sent 1 cert(s); the path only builds with an AIA fetch
- **ca.corp.test:9000** UNREACHABLE (high): ca.corp.test:9000: timeout
- **http://pki.ext.test/pub-issuing.crl** CRL_STALE (critical): nextUpdate passed 2.0h ago, clients will fail closed
