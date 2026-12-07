#!/bin/sh
# fw: VLAN gateway, zone firewall, and (from phase 7) the TLS inspecting proxy.
set -eu
. /lab/common.sh
wait_ifaces eth1 eth2
for v in 10 20 30; do ip link add link eth1 name "eth1.$v" type vlan id "$v"; done
ip addr add 10.10.10.1/24 dev eth1.10
ip addr add 10.20.20.1/24 dev eth1.20
ip addr add 10.30.30.1/24 dev eth1.30
ip addr add 203.0.113.1/24 dev eth2
for i in eth1 eth1.10 eth1.20 eth1.30 eth2; do ip link set "$i" up; done
ip route del default 2>/dev/null || true             # no path to the real internet
add_hosts
nft -f /lab/node/nftables.nft

if [ ! -f /etc/squid/generated/policy.conf ]; then
  echo "fw: build/squid/policy.conf not found, running as a plain router"
  ready
  exec sleep infinity
fi

# Squid runs as 'proxy' and can't read the root-owned 0600 key, so install copies.
install -d -o proxy -g proxy -m 750 /etc/squid/pki /var/log/squid /var/lib/squid
install -o proxy -g proxy -m 600 /lab/pki/corp-inspect.key   /etc/squid/pki/inspect.key
install -o proxy -g proxy -m 644 /lab/pki/corp-inspect.crt   /etc/squid/pki/inspect.crt
install -o proxy -g proxy -m 644 /lab/pki/pub-root.crt       /etc/squid/pki/upstream-roots.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-issuing.crt    /etc/squid/pki/foreign-intermediates.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-chain.pem      /etc/squid/pki/pub-chain.pem
install -o proxy -g proxy -m 644 /lab/pki/pub-issuing.crl.pem /etc/squid/pki/pub-issuing.crl.pem
rm -rf /var/lib/squid/ssl_db
su -s /bin/sh proxy -c "/usr/lib/squid/security_file_certgen -c -s /var/lib/squid/ssl_db -M 16MB"
cp /lab/node/squid.conf /etc/squid/squid.conf
squid -k parse -f /etc/squid/squid.conf
/lab/node/crl-sync.sh >> /var/log/squid/crl-sync.log 2>&1 &
ready
exec squid -N -d1 -f /etc/squid/squid.conf
