#!/usr/bin/env bash
# The 13 openssl assertions on the built and staged PKI (PROJECT_SPEC phase 2).
# One PASS/FAIL line each, every check runs, exits 1 if any failed.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${PKI_OUT:-$HERE/pki/out}"
B="$HERE/build"

if [[ ! -f "$OUT/pub-root.crt" || ! -d "$B/pki" ]]; then
  echo "FAIL  no PKI in $OUT or nothing staged in $B: run 'make pki' first"
  exit 1
fi

fails=0
check() {                       # check <n> <description> <command...>
  local n="$1" desc="$2"; shift 2
  if "$@" >/dev/null 2>&1; then echo "PASS  $n $desc"; else echo "FAIL  $n $desc"; fails=$((fails + 1)); fi
}

verify_pub() {                  # verify_pub [openssl verify options] <cert>
  openssl verify -CAfile "$OUT/pub-root.crt" -untrusted "$OUT/pub-issuing.crt" \
    -crl_check -CRLfile "$OUT/pub-issuing.crl.pem" "$@" 2>&1
}

fails_with() {                  # fails_with <message> [verify_pub args]: verify fails with that message
  local msg="$1" out; shift
  if out=$(verify_pub "$@"); then return 1; fi
  grep -q "$msg" <<<"$out"
}

one_cert() { [ "$(grep -c 'BEGIN CERTIFICATE' "$1")" -eq 1 ]; }

self_issued() {
  [ "$(openssl x509 -in "$1" -noout -subject | sed 's/^subject=//')" = \
    "$(openssl x509 -in "$1" -noout -issuer | sed 's/^issuer=//')" ]
}

text_has() {                    # text_has <cert> <pattern>...: every pattern is in the cert text
  local text f="$1"; shift
  text=$(openssl x509 -in "$f" -noout -text) || return 1
  for p in "$@"; do grep -qF -- "$p" <<<"$text" || return 1; done
}

corp_chain_ok() {
  openssl verify -CAfile "$OUT/corp-root.crt" "$OUT/corp-issuing.crt" "$OUT/corp-inspect.crt"
}

pin_matches() {
  local want got
  want=$(openssl x509 -in "$OUT/certs/pinned.ext.test.crt" -noout -pubkey \
         | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64) || return 1
  got=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["pinned.ext.test"])' \
        "$B/pki/client1/pins.json") || return 1
  [ -n "$want" ] && [ "$want" = "$got" ]
}

no_root_keys() { [ -z "$(find "$B" \( -name '*root.key' -o -name 'pub-issuing.key' \) -print)" ]; }

check 1  "good.ext.test verifies with the CRL"           verify_pub "$OUT/certs/good.ext.test.crt"
check 2  "revoked.ext.test fails: certificate revoked"   fails_with "certificate revoked" "$OUT/certs/revoked.ext.test.crt"
check 3  "expired.ext.test fails: certificate has expired" fails_with "certificate has expired" "$OUT/certs/expired.ext.test.crt"
check 4  "wronghost.ext.test fails: hostname mismatch"   fails_with "hostname mismatch" -verify_hostname wronghost.ext.test "$OUT/certs/wronghost.ext.test.crt"
check 5  "incomplete.ext.test serves exactly one cert"   one_cert "$OUT/certs/incomplete.ext.test.fullchain.pem"
check 6  "selfsigned.ext.test subject equals issuer"     self_issued "$OUT/certs/selfsigned.ext.test.crt"
check 7  "corp-issuing and corp-inspect chain to corp-root" corp_chain_ok
check 8  "corp-issuing is name constrained to corp.test" text_has "$OUT/corp-issuing.crt" "Permitted:" "DNS:corp.test"
check 9  "corp-inspect has pathlen:0"                    text_has "$OUT/corp-inspect.crt" "pathlen:0"
check 10 "ocsp-responder has OCSP Signing and No Check"  text_has "$OUT/certs/ocsp-responder.crt" "OCSP Signing" "OCSP No Check"
check 11 "published pub-issuing.crt is DER"              openssl x509 -inform DER -in "$B/publish/pub-issuing.crt" -noout
check 12 "client1 pins.json matches pinned.ext.test SPKI" pin_matches
check 13 "no root or pub-issuing key under build/"       no_root_keys

if [ "$fails" -gt 0 ]; then
  echo "check_pki: $fails assertion(s) failed"
  exit 1
fi
echo "check_pki: all assertions ok"
