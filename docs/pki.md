# The two PKIs

The lab has two certificate hierarchies, both built by `scripts/build_pki.sh` with plain OpenSSL and EC P-256 keys. One stands in for the public web PKI, the other is the company's own. Keeping them apart is what makes the inspection story work: clients trust both roots, but only the corp side is under my control.

| CA | Signed by | Constraints | Key lives on | Job |
|---|---|---|---|---|
| Lab Public Root CA | itself | CA | the laptop only | The "public" root that every client trusts |
| Lab Public Issuing CA 1 | Lab Public Root CA | pathlen 0 | the laptop only | Issues every `*.ext.test` cert, publishes a CRL |
| Lab Public OCSP Responder | Lab Public Issuing CA 1 | EKU OCSPSigning | web-ext | Signs OCSP answers for the issuing CA |
| Corp Root CA | itself | CA | the laptop only, never on a node | The corporate trust anchor on managed devices |
| Corp Issuing CA 1 | Corp Root CA | pathlen 0, permitted DNS `corp.test` | ca (step-ca) | Issues internal certs over ACME |
| Corp TLS Inspection CA | Corp Root CA | pathlen 0, no name constraints | fw (Squid) | Signs the forged certs Squid shows clients |

Private keys never go in the repo. `build_pki.sh` writes everything to `pki/out/`, and `stage_pki.sh` copies each node only what it needs into `build/pki/<node>/`. Both folders are ignored by git.

## The inspection CA is a subordinate, not a new root

Managed devices already trust the corp root, so making the inspection CA a subordinate means nothing new gets pushed to them. It can also be revoked or rotated without touching the root.

It's also the most dangerous key in the lab. It can't be name constrained, because its whole job is signing any name, so anyone holding it can impersonate any site to every managed device. In a real deployment that key belongs in an HSM on the firewall.

Squid sends the inspection CA along with every forged cert, so `tls-cert=` points at the inspection CA alone. Adding the root there just wastes bytes on every handshake.

## Name constraints on the corp issuing CA

Corp Issuing CA 1 carries a critical name constraint that permits only DNS names under `corp.test`. The point is to limit the damage if the step-ca key leaks: it still can't mint a cert for `bank.ext.test` that any client would accept.

I wanted to see where the "no" actually comes from, so I asked step-ca for a cert for `bank.ext.test` from the intranet node:

```
step ca certificate bank.ext.test /tmp/x.crt /tmp/x.key --provisioner acme \
  --ca-url https://ca.corp.test:9000 --root /lab/pki/corp-root.crt --standalone
```

step-ca accepted the order. It doesn't check the name constraint when the order is created. The http-01 challenge then failed, because the CA looked up `bank.ext.test`, got the internet address, and found no token there:

```
Unable to validate challenge: The server could not connect to validation target
```

That's a "no", but for the wrong reason. So I pointed `bank.ext.test` at the intranet node in the ca node's `/etc/hosts` for one run and used `--webroot`, so the challenge would pass. This time the order went through validation and failed at the last step. The client only got a generic error:

```
error finalizing order: The server experienced an internal error
```

step-ca's own log has the real reason:

```
error finalizing order: error signing certificate for order ...: DNS name "bank.ext.test" is not permitted by any constraint
```

So step-ca checks its issuing CA's name constraints when it signs. Even if it didn't, OpenSSL and browsers enforce the constraint on the client side, because it's in the CA cert itself. The ACME error a client sees doesn't say why, so check the CA's log when an order fails at finalize.

## Five minute certs over ACME

The corp side has no CRL and no OCSP. Certs from step-ca last 5 minutes instead, so a cert that should die simply stops being renewed. Short lifetimes replace revocation.

intranet gets its cert over ACME http-01. nginx serves the challenge from `/var/www/acme` on port 80, and `step ca certificate` places the order. The cert step-ca hands out says valid for six minutes, because step-ca backdates notBefore by one minute to allow for clock skew. It has serverAuth and clientAuth, which matters for the next part.

`step ca renew --daemon` keeps the cert fresh. It renews about two thirds of the way through the cert's life, with some jitter, and authenticates to the CA with the current cert over mTLS. That's why the leaf needs clientAuth. After each renewal it runs `nginx -s reload`. In L01 the daemon replaced the cert by itself after 144 seconds.

## When the CA goes away

Renewal needs a valid cert, and step-ca is set up with `allowRenewalAfterExpiry: false`. So if the CA is unreachable for longer than a cert's remaining life, the renew daemon can never succeed again. intranet's `start.sh` has a watchdog for that: every 10 seconds it checks the cert, and once the cert is no longer valid it kills the daemon, waits for the CA, and places a fresh ACME order.

L02 tests the whole path. It takes the ca node's link down, waits for clients to see an expired cert, then brings the link back. In my run clients saw the expired cert 305 seconds after the CA went away, and intranet served a new cert 16 seconds after the link came back.

Short-lived certs make the CA a hard dependency. With 5 minute certs, a CA outage longer than a few minutes takes every internal service down with it. Real deployments use longer lifetimes, like 24 hours, for exactly that reason. Five minutes keeps the lab fast enough to watch.

## The public side: CRL and OCSP

Public certs live 90 days, so they need revocation. Lab Public Issuing CA 1 publishes a CRL at `http://pki.ext.test/pub-issuing.crl`, and a delegated responder answers OCSP at `http://ocsp.ext.test`. Both URLs are in every leaf. The AIA caIssuers URL (`http://pki.ext.test/pub-issuing.crt`) serves DER, not PEM, because Squid's AIA fetch silently failed on PEM.

[decryption-policy.md](decryption-policy.md) covers how the proxy uses both, and what each costs in delay: 27 seconds for the CRL path in B05, 6.4 seconds for OCSP in B06.
