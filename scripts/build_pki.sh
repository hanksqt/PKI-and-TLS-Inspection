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
