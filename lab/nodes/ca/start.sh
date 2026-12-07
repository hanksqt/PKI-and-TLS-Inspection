#!/bin/sh
set -eu
. /lab/common.sh
wait_ifaces eth1
ip addr add 10.30.30.10/24 dev eth1
ip link set eth1 up
ip route replace default via 10.30.30.1 dev eth1
add_hosts
mkdir -p /var/lib/step-ca
ready
exec step-ca /lab/node/ca.json
