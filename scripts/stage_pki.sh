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
