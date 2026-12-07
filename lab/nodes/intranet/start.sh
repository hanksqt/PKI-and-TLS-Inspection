#!/bin/sh
# intranet: nginx with a 5 minute cert from step-ca over ACME http-01, renewed by
# `step ca renew --daemon`. If the cert expires while the CA is down, renewal is
# impossible (allowRenewalAfterExpiry is false), so place a fresh ACME order.
set -eu
. /lab/common.sh
CA_URL=https://ca.corp.test:9000
ROOT=/lab/pki/corp-root.crt
CRT=/etc/tls/intranet.crt
KEY=/etc/tls/intranet.key

wait_ifaces eth1
ip addr add 10.30.30.20/24 dev eth1
ip link set eth1 up
ip route replace default via 10.30.30.1 dev eth1
add_hosts
trust_anchors corp-root.crt
mkdir -p /var/www/acme /etc/tls
cp /lab/node/http.conf /etc/nginx/conf.d/00-http.conf
nginx

wait_ca() { until step ca health --ca-url "$CA_URL" --root "$ROOT" >/dev/null 2>&1; do sleep 2; done; }
issue() {
  step ca certificate intranet.corp.test "$CRT" "$KEY" \
    --provisioner acme --ca-url "$CA_URL" --root "$ROOT" --webroot /var/www/acme --force
}

wait_ca
issue
cp /lab/node/https.conf /etc/nginx/conf.d/10-https.conf
nginx -s reload
ready

while true; do
  step ca renew --daemon --exec "nginx -s reload" --ca-url "$CA_URL" --root "$ROOT" "$CRT" "$KEY" &
  pid=$!
  # Watchdog: once the cert is no longer valid, the daemon can never succeed.
  while kill -0 "$pid" 2>/dev/null; do
    if ! step certificate verify "$CRT" --roots "$ROOT" >/dev/null 2>&1; then
      echo "intranet: certificate is no longer valid, stopping the renew daemon"
      kill "$pid" 2>/dev/null || true
    fi
    sleep 10
  done
  echo "intranet: waiting for the CA, then placing a new ACME order"
  wait_ca
  issue && nginx -s reload
done
