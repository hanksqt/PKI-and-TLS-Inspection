#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add "$LAB_ADDR" dev eth1
ip link set eth1 up
ip route replace default via "$LAB_GW" dev eth1     # all lab traffic crosses fw, never eth0
add_hosts
# shellcheck disable=SC2086
trust_anchors $LAB_TRUST
ready
exec sleep infinity
