#!/bin/sh
# web-ext: stub until phase 5. Address, route and hosts only, no service yet.
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 203.0.113.10/24 dev eth1
ip link set eth1 up
ip route del default 2>/dev/null || true       # the "internet" needs no route back: fw masquerades
add_hosts
ready
exec sleep infinity
