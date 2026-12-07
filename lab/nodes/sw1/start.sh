#!/bin/sh
# sw1: one VLAN-aware Linux bridge. eth1 is the trunk to fw, eth2..eth6 are access ports.
set -eu
. /lab/common.sh
wait_ifaces eth1 eth2 eth3 eth4 eth5 eth6
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
for i in eth1 eth2 eth3 eth4 eth5 eth6; do ip link set "$i" master br0; ip link set "$i" up; done
ip link set br0 up
for v in 10 20 30; do bridge vlan add dev eth1 vid "$v"; done          # tagged trunk
bridge vlan add dev eth2 vid 10 pvid untagged                         # client1
bridge vlan add dev eth3 vid 20 pvid untagged                         # guest1
for p in eth4 eth5 eth6; do bridge vlan add dev "$p" vid 30 pvid untagged; done
ready
exec sleep infinity
