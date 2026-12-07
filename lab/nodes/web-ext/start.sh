#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 203.0.113.10/24 dev eth1
ip link set eth1 up
ip route del default 2>/dev/null || true     # fw masquerades, so no return routes needed
add_hosts
/lab/node/restart-ocsp.sh
cp /lab/node/nginx.conf /etc/nginx/nginx.conf
nginx -t
ready
exec nginx -g 'daemon off;'
