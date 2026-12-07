# Five minute demo

This is the walkthrough for a screen share or an interview. It needs the lab running, so start with `make venv pki images policy deploy wait`, or stop `make all` before it destroys everything.

## 1. Watch the issuer change

Same client, two sites:

```bash
docker exec clab-tlslab-client1 sh -c \
  'echo | openssl s_client -proxy proxy.corp.test:3128 -connect good.ext.test:443 -servername good.ext.test 2>/dev/null | openssl x509 -noout -issuer'
docker exec clab-tlslab-client1 sh -c \
  'echo | openssl s_client -proxy proxy.corp.test:3128 -connect bank.ext.test:443 -servername bank.ext.test 2>/dev/null | openssl x509 -noout -issuer'
```

```
issuer=O=Corp, CN=Corp TLS Inspection CA
issuer=O=Lab Public Trust, CN=Lab Public Issuing CA 1
```

good.ext.test is decrypted, so Squid forged its cert from the inspection CA. bank.ext.test is in the finance category, so Squid spliced it and the client sees the real issuer.

Now send a real request to each and look at Squid's log:

```bash
docker exec clab-tlslab-client1 curl -s -o /dev/null -x proxy.corp.test:3128 https://good.ext.test/
docker exec clab-tlslab-client1 curl -s -o /dev/null -x proxy.corp.test:3128 https://bank.ext.test/
docker exec clab-tlslab-fw tail -n 4 /var/log/squid/access.log
```

The decrypted session has a `GET https://good.ext.test/` line with the full URL. The spliced one only has CONNECT lines with the hostname. That difference is what decryption buys you.

## 2. Why we don't decrypt everything

```bash
make scenarios GROUP=break ONLY=B01
```

B01 applies a policy that decrypts the pinned app. The probe still connects, but `pin_ok=False`: the forged cert has a different key, so a pinning client would refuse it. The `pinned-apps` rule in `policy/decryption.yaml` is what prevents that.

## 3. The 2 a.m. outage

```bash
make crl-stale
```

Wait about 30 seconds for crl-sync to install it, then probe an ordinary site:

```bash
docker exec clab-tlslab-client1 tlslab probe tls --host good.ext.test --proxy proxy.corp.test:3128
```

`http_status` is 503 and `squid_tls_code` is `X509_V_ERR_CRL_HAS_EXPIRED`. Nothing is wrong with good.ext.test. Its CA's CRL is stale, and the proxy fails closed. The scanner sees the actual cause:

```bash
docker exec clab-tlslab-noc tlslab scan --inventory /lab/noc/inventory.yaml --format md
```

The CRLs table shows `CRL_STALE (critical)` on `pub-issuing.crl`. Put it back and probe again after about 30 seconds:

```bash
make crl-fresh
```

## 4. CRL vs OCSP

After `make break`, open `reports/scenarios-break.md` and compare the B05 and B06 rows. Revocation through the CRL waits for the next sync (about 30 s). Through OCSP it lands within the validator's 5 second cache.

## 5. Short-lived certs

```bash
watch -n 5 "docker exec clab-tlslab-client1 sh -c 'echo | openssl s_client -connect intranet.corp.test:443 -servername intranet.corp.test 2>/dev/null | openssl x509 -noout -serial -enddate'"
```

The cert lives 6 minutes (5, plus step-ca's 1 minute backdate). Within a few minutes the serial changes on its own: `step ca renew --daemon` renewed it about two thirds of the way through its life.
