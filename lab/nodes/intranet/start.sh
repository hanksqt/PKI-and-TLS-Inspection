#!/bin/sh
# intranet: stub until phase 11. Address, route and hosts only, no service yet.
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 10.30.30.20/24 dev eth1
ip link set eth1 up
ip route replace default via 10.30.30.1 dev eth1     # all lab traffic crosses fw, never eth0
add_hosts
ready
exec sleep infinity
