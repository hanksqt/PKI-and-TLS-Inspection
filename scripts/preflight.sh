#!/usr/bin/env bash
# Phase 0 preflight: is this machine ready to run the lab?
# One PASS/FAIL line per check, every check runs, exits 1 if any check failed.
set -uo pipefail

MODULES=(8021q bridge nft_ct nft_redir nft_reject_inet nf_log_syslog)
MIN_KERNEL=6.6
MIN_CLAB=0.60.0
MAX_SKEW=60

fails=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
hint() { echo "      hint: $*"; }

# ver_ge A B: true when version A >= version B.
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

# 1. WSL2 or Linux, kernel >= 6.6 (only a warning on real Linux).
kernel=$(uname -r)
kver=$(echo "$kernel" | grep -oE '^[0-9]+\.[0-9]+')
if [ "$(uname -s)" != "Linux" ] || [ -z "$kver" ]; then
    fail "1 kernel: not Linux ($(uname -s) $kernel)"
elif [[ "$kernel" == *microsoft* || "$kernel" == *Microsoft* ]]; then
    if ver_ge "$kver" "$MIN_KERNEL"; then
        pass "1 kernel: WSL2 $kernel"
    else
        fail "1 kernel: WSL $kernel is older than $MIN_KERNEL"
        hint "wsl --update (PowerShell), then wsl --shutdown"
    fi
elif ver_ge "$kver" "$MIN_KERNEL"; then
    pass "1 kernel: Linux $kernel"
else
    pass "1 kernel: Linux $kernel (warning: older than $MIN_KERNEL, untested)"
fi

# 2. Kernel modules. Skip sudo when they are all loaded already.
missing=()
for m in "${MODULES[@]}"; do
    [ -d "/sys/module/$m" ] || missing+=("$m")
done
if [ "${#missing[@]}" -eq 0 ]; then
    pass "2 modules: ${MODULES[*]} loaded"
elif sudo modprobe -a "${MODULES[@]}"; then
    pass "2 modules: loaded ${missing[*]}"
else
    fail "2 modules: sudo modprobe -a ${MODULES[*]} failed"
    hint "wsl --update (PowerShell), then wsl --shutdown"
fi

# 3. Docker without sudo.
if docker info >/dev/null 2>&1; then
    pass "3 docker: $(docker info --format '{{.ServerVersion}}' 2>/dev/null) reachable without sudo"
else
    fail "3 docker: 'docker info' failed without sudo"
    hint "sudo usermod -aG docker \$USER, then wsl --shutdown and reopen"
fi

# 4. Containerlab >= 0.60.
clab=$(containerlab version 2>/dev/null | awk '$1 == "version:" {print $2; exit}')
if [ -z "$clab" ]; then
    fail "4 containerlab: not installed or 'containerlab version' failed"
    hint "curl -sL https://containerlab.dev/setup | sudo -E bash -s \"all\""
elif ver_ge "$clab" "$MIN_CLAB"; then
    pass "4 containerlab: $clab"
else
    fail "4 containerlab: $clab is older than $MIN_CLAB"
fi

# 5. OpenSSL 3.x.
ossl=$(openssl version 2>/dev/null | awk '{print $2}')
if [[ "$ossl" == 3.* ]]; then
    pass "5 openssl: $ossl"
else
    fail "5 openssl: want 3.x, got '${ossl:-none}'"
fi

# 6. Python 3.13 via uv, with SSLSocket.get_unverified_chain (the scanner needs it).
# --no-project keeps this from building or syncing the repo's .venv.
if ! command -v uv >/dev/null 2>&1; then
    fail "6 python: uv not on PATH"
    hint "curl -LsSf https://astral.sh/uv/install.sh | sh, open a new shell, uv python install 3.13"
elif uv run --no-project --python 3.13 python -c \
        'import ssl; assert hasattr(ssl.SSLSocket, "get_unverified_chain")' >/dev/null 2>&1; then
    pass "6 python: $(uv run --no-project --python 3.13 python -V 2>/dev/null) has get_unverified_chain"
else
    fail "6 python: uv run --python 3.13 failed, or ssl.SSLSocket has no get_unverified_chain"
    hint "uv python install 3.13"
fi

# 7. Repo on the Linux filesystem, not the Windows drive.
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
if [[ "$repo" == /mnt/* ]]; then
    fail "7 repo path: $repo is on /mnt"
    hint "clone into ~/code/ instead"
else
    pass "7 repo path: $repo"
fi

# 8. Clock within 60 s of github.com's Date header.
hdr=$(curl -sI --max-time 10 https://github.com 2>/dev/null | tr -d '\r' | awk -F': ' 'tolower($1) == "date" {print $2; exit}')
remote=$(date -d "$hdr" +%s 2>/dev/null)
if [ -z "$hdr" ] || [ -z "$remote" ]; then
    fail "8 clock: could not read a Date header from https://github.com"
else
    skew=$(( $(date +%s) - remote ))
    if [ "${skew#-}" -le "$MAX_SKEW" ]; then
        pass "8 clock: ${skew}s off github.com"
    else
        fail "8 clock: ${skew}s off github.com (limit ${MAX_SKEW}s)"
        hint "sudo hwclock -s, or wsl --shutdown and reopen"
    fi
fi

if [ "$fails" -gt 0 ]; then
    echo "preflight: $fails check(s) failed"
    exit 1
fi
echo "preflight: all checks ok"
