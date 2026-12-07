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
