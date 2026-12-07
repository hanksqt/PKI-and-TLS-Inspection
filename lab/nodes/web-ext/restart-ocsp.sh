#!/bin/sh
# (Re)start the OCSP responder. It reads index.txt once at start, so revoke.sh calls this.
pkill -f 'openssl ocsp' 2>/dev/null || true
sleep 0.5
setsid openssl ocsp -index /lab/pki/ocsp/index.txt -port 2560 \
  -rsigner /lab/pki/ocsp-responder.crt -rkey /lab/pki/ocsp-responder.key \
  -CA /lab/pki/pub-issuing.crt -ndays 1 >> /var/log/ocsp.log 2>&1 < /dev/null &
