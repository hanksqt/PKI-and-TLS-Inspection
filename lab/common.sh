# shellcheck shell=sh
# Sourced by every node's start.sh.

wait_ifaces() {            # Containerlab adds data links after the container starts.
  for i in "$@"; do
    n=0
    until ip link show "$i" >/dev/null 2>&1; do
      n=$((n + 1)); [ "$n" -gt 240 ] && { echo "timeout waiting for $i" >&2; exit 1; }
      sleep 0.5
    done
  done
}

add_hosts() {              # The only name resolution in the lab.
  grep -q '^# tlslab hosts' /etc/hosts || { echo '# tlslab hosts' >> /etc/hosts; cat /lab/hosts >> /etc/hosts; }
}

trust_anchors() {          # trust_anchors corp-root.crt pub-root.crt
  for f in "$@"; do cp "/lab/pki/$f" "/usr/local/share/ca-certificates/${f%.crt}.crt"; done
  update-ca-certificates >/dev/null
}

ready() { touch /tmp/ready; echo "$(hostname) ready"; }
