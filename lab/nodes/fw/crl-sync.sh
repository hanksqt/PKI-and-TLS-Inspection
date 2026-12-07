#!/bin/sh
# Pulls the issuing CA's CRL, checks its signature, installs it for Squid.
URL="${CRL_URL:-http://pki.ext.test/pub-issuing.crl}"
DST=/etc/squid/pki/pub-issuing.crl.pem
while true; do
  if curl -fsS --max-time 5 "$URL" -o /tmp/crl.der \
     && openssl crl -inform DER -in /tmp/crl.der -out /tmp/crl.pem 2>/dev/null \
     && openssl crl -in /tmp/crl.pem -CAfile /etc/squid/pki/pub-chain.pem -noout 2>/dev/null; then
    if ! cmp -s /tmp/crl.pem "$DST"; then
      install -o proxy -g proxy -m 644 /tmp/crl.pem "$DST"
      squid -k reconfigure -f /etc/squid/squid.conf
      echo "$(date -u +%FT%TZ) installed CRL $(openssl crl -in "$DST" -noout -crlnumber) $(openssl crl -in "$DST" -noout -nextupdate)"
    fi
  else
    echo "$(date -u +%FT%TZ) CRL fetch or signature check failed, keeping the current CRL"
  fi
  sleep "${CRL_SYNC_INTERVAL:-30}"
done
