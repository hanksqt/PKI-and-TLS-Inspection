# Decryption policy

This page explains how the lab decides what to decrypt and how it judges the server's certificate. Everything comes from one file, `policy/decryption.yaml`. I wanted it to look like a firewall decryption policy, a first-match rulebase plus a decryption profile, and not like a Squid config.

`tlslab policy render` turns the YAML into `build/squid/policy.conf`, and `squid.conf` includes that file. I never edit Squid by hand. `tlslab lab policy-apply FILE` lints, renders, asks Squid to parse the result, and only then reconfigures. If Squid rejects the new file, the old one goes back in place.

## The rulebase

Rules are walked top to bottom and the first match wins. A rule matches on `zone` (source subnets), `category` (lists of hostnames that stand in for a URL category feed) or `sni`. Keys inside one rule are ANDed, and values inside one key are ORed. `any: true` matches everything and has to stand alone.

There are three actions:

| Action | Squid verb at step 2 | What happens |
|---|---|---|
| `terminate` | `terminate` | Squid drops the connection right after the ClientHello |
| `no-decrypt` | `splice` | Squid passes the TLS session through untouched |
| `decrypt` | `stare` | Squid keeps going to step 3 and bumps the session there |

The default policy, in order:

1. `block-malware` terminates anything in the malware category.
2. `guest-no-decrypt` splices the guest zone, because guest devices don't trust the inspection CA (B03 shows what happens otherwise).
3. `finance-privacy` splices banking and health sites.
4. `pinned-apps` splices `pinned.ext.test`, because a forged cert breaks a key pin (B01).
5. `client-cert-apps` splices `mtls.ext.test`, because Squid has no client cert to present (B02).
6. `decrypt-the-rest` decrypts everything else.

`tlslab policy lint` catches the mistakes that are easy to make by hand: duplicate rule names (E003), a zone or category that isn't defined (E006, E007), no catch-all at the end (E010), rules after the catch-all that can never match (E011), and a rule whose categories are all empty so it matches nothing (W102). It also warns when the profile lets a bad certificate through silently (W103).

A terminated session doesn't end with a TLS alert. Squid just closes the socket, so a client sees an unexpected EOF during the handshake. S03 checks for exactly that.

## Squid's three steps

Squid looks at a TLS connection in three steps, and each step knows more than the one before:

1. Step 1 has the TCP connection, or the CONNECT request on the explicit port. No SNI yet.
2. Step 2 has the client's ClientHello, so the SNI is known.
3. Step 3 has the server's certificate.

The catch is that the action you take at one step limits what you can do at the next. After `peek` at step 2 you can't bump, and after `stare` you can't splice. So the renderer makes every rulebase decision at step 2:

```
ssl_bump peek step1 all
ssl_bump terminate step2 r1_block_malware_category
ssl_bump splice step2 r2_guest_no_decrypt_zone
...
ssl_bump stare step2 all
ssl_bump bump step3 all
```

Everyone gets peeked at step 1, so the SNI is available for the step 2 rules. Only stared sessions reach step 3, and by then Squid holds the real server cert. That lets the forged cert copy the real one's names and dates, and lets the profile judge the real cert before anything gets decrypted.

## Explicit and transparent

The same policy runs in both modes. Clients that know about the proxy send a CONNECT to `proxy.corp.test:3128`. Clients that don't are caught by an nftables `redirect` on fw, which sends corp and guest traffic to the internet on tcp/443 into Squid's intercept port 3129. Squid peeks at the ClientHello for the SNI, so the rulebase sees the same name either way.

Two things look different in transparent mode. The access log's CONNECT line shows the destination IP (`url=203.0.113.10:443`) because there was no CONNECT with a name, so I match log lines by `sni`. And Squid's docs say it only catches a hostname mismatch when generating the cert if the CONNECT carried a name. S07 still fails on the client in transparent mode, because the forged cert copies the server's wrong SAN, so the client's own hostname check catches it.

## The decryption profile

The profile says what to do about problems with the server's own certificate. It only applies to decrypted sessions. A spliced session goes end to end, so the client does its own checking.

| Profile key | Default | Squid line | What the client sees |
|---|---|---|---|
| `expired` | `block` | `sslproxy_cert_error deny certerr_expired` | HTTP 503 error page, served over a trusted forged cert (S04) |
| `not_yet_valid` | `block` | `sslproxy_cert_error deny certerr_not_yet_valid` | Same as expired |
| `revoked` | `block` | `sslproxy_cert_error deny certerr_revoked` | HTTP 503 (S05) |
| `untrusted_issuer` | `forward-untrust` | `sslproxy_cert_error allow certerr_untrusted_issuer` | Squid signs the forged cert with an untrusted key, so the client gets its own cert warning (S06) |
| `hostname_mismatch` | `forward-untrust` | `sslproxy_cert_error allow certerr_hostname_mismatch` | The forged cert keeps the wrong name, so the client's hostname check fails (S07) |
| `revocation_unknown` | `allow` | `sslproxy_cert_error allow certerr_revocation_unknown` | Soft-fail when Squid has no CRL for the issuer |
| anything else | | `sslproxy_cert_error deny all` | HTTP 503 |

Forward-untrust is the part I like most. The proxy doesn't hide the problem behind a block page, and it doesn't hand the user a trusted cert for a site it couldn't verify either. It passes the problem along: for the self-signed site, the forged cert is self-signed too, and the client sees its usual warning. That mirrors Forward Untrust on PAN-OS.

`min_tls_version` becomes `min-version=` on `tls_outgoing_options`, so Squid won't talk to servers below TLS 1.2.

## The per-error gotcha

Squid runs `sslproxy_cert_error` once for each certificate error, not once per connection. If any single error is denied, the connection fails.

That bit me with the self-signed persona. `untrusted_issuer: forward-untrust` was set, and the site still got a 503. The reason was `crlfile=`. With a CRL file loaded, OpenSSL wants a CRL for every issuer in the chain, and it reports `X509_V_ERR_UNABLE_TO_GET_CRL` for any issuer it has no CRL for. The self-signed cert is its own issuer, so it collected two errors: self-signed (allowed) and no CRL (denied by `deny all`). The fix was the `revocation_unknown: allow` line.

The access log shows both errors on one line, which is how I found it:

```
cert_errors=X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT@depth=0:X509_V_ERR_UNABLE_TO_GET_CRL@depth=0
```

So when a profile setting seems to be ignored, read `cert_errors` in the log first. There's usually a second error you didn't plan for.

## Incomplete chains, AIA and crlfile

`incomplete.ext.test` sends only its leaf cert and leaves out the intermediate. Browsers usually cope by fetching the intermediate from the URL in the cert's AIA extension, and Squid can do the same if `http_access` lets its own fetches out:

```
acl aia_fetch transaction_initiator certificate-fetching
http_access allow aia_fetch
```

In the prototype the AIA fetch worked, but validation then failed with `X509_V_ERR_KEYUSAGE_NO_CRL_SIGN` while `crlfile=` was set. I don't know the root cause. Loading the intermediate up front fixed it:

```
sslproxy_foreign_intermediate_certs /etc/squid/pki/foreign-intermediates.pem
```

The lab keeps both lines. The intermediate store handles the sites I know about, and AIA is there for the rest. PAN-OS has the AIA half as a decryption profile setting, Automatically Fetch Intermediate Certificates (see [palo-alto-mapping.md](palo-alto-mapping.md)). With the store in place S08 passes: the client gets a complete chain from the Corp inspection CA, even though the real server never sent one.

## Keeping the CRL fresh

`revocation.method: crl` renders `crlfile=` on `tls_outgoing_options`. Squid only reads that file at startup and on reconfigure, so something has to keep it current. That's `lab/nodes/fw/crl-sync.sh`. Every 30 seconds it fetches `http://pki.ext.test/pub-issuing.crl`, checks the signature against the issuing CA, and if the CRL changed it installs it and runs `squid -k reconfigure`. A fetch or signature failure keeps the current CRL. The script logs to `/var/log/squid/crl-sync.log`.

The sync interval is the revocation delay. In B05 I revoke `victim-a.ext.test` and probe it every 2 seconds. The proxy blocked it after 27 seconds on my run. It's anywhere from a couple of seconds to a little over 30, depending on where in the sync cycle the revoke lands.

crl-sync installs any correctly signed CRL, even a stale one, because that's what the CA published. B04 publishes a CRL whose nextUpdate is in the past. Within 10 seconds every decrypted site from that issuer turns into a 503 with `X509_V_ERR_CRL_HAS_EXPIRED`, and it took 33 seconds to recover once a fresh CRL was out. I thought about making the sync refuse stale CRLs, but that would hide the CA's problem behind the proxy. The real fix is watching the CRL, which is the scanner's `CRL_STALE` finding.

## OCSP through a validator helper

The other revocation path is OCSP (`revocation.method: ocsp` or `both`). Squid doesn't do OCSP for upstream certs by itself, but it can hand every server cert to a helper program, `sslcrtvalidator_program`. Mine is `tlslab-validator`. Squid sends it the leaf, the chain and every error OpenSSL already found. The helper answers with the final list of errors, so it echoes back all of Squid's errors and then adds its own. Dropping one would quietly allow it.

For the leaf, the helper asks the responder named in the cert's AIA extension. It checks the answer before trusting it: the response must be signed by the issuer, or by a responder cert the issuer signed with the OCSPSigning EKU, and it must be current, with 5 minutes of clock skew allowed. The issuer has to be the chain cert whose key really signed the leaf. The chain comes from the server, so a cert with the right name but another key proves nothing.

`REVOKED` adds `X509_V_ERR_CERT_REVOKED`, and the profile's `revoked: block` turns it into a 503. Anything else that isn't a clean answer (the responder is down, the answer is unsigned or stale, or the responder doesn't know the cert) adds `X509_V_ERR_UNABLE_TO_GET_CRL`. That's a deliberate choice. OpenSSL has OCSP-specific error names, but I'm not sure Squid 6 acts on them, so I reuse the CRL-unavailable name, and `revocation_unknown` decides about both the same way. With `--unknown ignore` the helper adds nothing.

Squid caches the helper's answers for `validator_ttl`. The OCSP demo policy sets it to 5 seconds, and that's the whole difference from the CRL path. In B06 the proxy blocked `victim-b.ext.test` 6.4 seconds after the revoke, against 27 seconds for B05 over CRL. Each decision lands in `cache.log`:

```
tlslab-validator: host=victim-b.ext.test serial=0x100a ocsp=revoked (keyCompromise) errors=X509_V_ERR_CERT_REVOKED
```

The cost is a responder round trip for every cert Squid hasn't cached, and a soft-fail when the responder is down. The CRL path has neither problem but reacts slower. `both` renders the two together.
