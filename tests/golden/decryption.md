# Decryption report

Generated 2026-12-07T12:00:00Z from `reports/access.log`: 8 log lines, 0 skipped, 7 TLS sessions, 0 plain HTTP requests.

## Decisions

| Decision | Sessions |
|---|---|
| bump | 5 |
| splice | 1 |
| terminate | 1 |
| other | 0 |

## Outcomes

| Outcome | Sessions |
|---|---|
| Decrypted | 2 |
| Not decrypted | 1 |
| Terminated | 1 |
| Blocked by profile | 3 |
| Forward untrust (part of decrypted) | 1 |
| Other | 0 |

## By SNI

| SNI | Sessions | Decrypted | Not decrypted | Terminated | Blocked by profile | Forward untrust | Other |
|---|---|---|---|---|---|---|---|
| blocked.ext.test | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| good.ext.test | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| mtls.ext.test | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| revoked.ext.test | 2 | 1 | 0 | 0 | 1 | 1 | 0 |
| selfsigned.ext.test | 1 | 0 | 0 | 0 | 1 | 0 | 0 |

## Certificate errors

| Error | Sessions |
|---|---|
| X509_V_ERR_CERT_REVOKED | 2 |
| X509_V_ERR_CRL_HAS_EXPIRED | 1 |
| X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT | 1 |
| X509_V_ERR_UNABLE_TO_GET_CRL | 1 |

## What decryption buys you

Squid saw 4 HTTP requests with their full URLs (3 distinct) inside decrypted sessions. For the 1 spliced and 1 terminated sessions it saw only the SNI.

- `https://good.ext.test/`
- `https://revoked.ext.test/`
- `https://selfsigned.ext.test/`
