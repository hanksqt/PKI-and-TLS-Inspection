"""Checks on the running lab. Pure logic: every command goes through an injected executor."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass

from tlslab.labctl.docker import ExecResult

Executor = Callable[[str, list[str]], ExecResult]

NODES = ("sw1", "fw", "web-ext", "ca", "intranet", "client1", "guest1", "noc")

# PROJECT_SPEC 2.3. VLAN entries are (vid, pvid, egress untagged).
SW1_VLANS = {
    "eth1": {(10, False, False), (20, False, False), (30, False, False)},
    "eth2": {(10, True, True)},
    "eth3": {(20, True, True)},
    "eth4": {(30, True, True)},
    "eth5": {(30, True, True)},
    "eth6": {(30, True, True)},
}
FW_ADDRS = {
    "eth1.10": "10.10.10.1/24",
    "eth1.20": "10.20.20.1/24",
    "eth1.30": "10.30.30.1/24",
    "eth2": "203.0.113.1/24",
}
GATEWAYS = {
    "client1": "10.10.10.1",
    "guest1": "10.20.20.1",
    "noc": "10.30.30.1",
    "ca": "10.30.30.1",
    "intranet": "10.30.30.1",
}
PINGS_OK = [
    ("client1", "10.10.10.1"),
    ("client1", "203.0.113.10"),
    ("guest1", "203.0.113.10"),
    ("noc", "203.0.113.10"),
    ("client1", "10.30.30.20"),
    ("intranet", "10.30.30.10"),
]
PING_BLOCKED = ("guest1", "10.30.30.20")


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str

    def line(self) -> str:
        return f"{'PASS' if self.ok else 'FAIL'}  {self.name}: {self.detail}"


class CheckFailed(Exception):
    """Raised inside a check to fail it with a one-line reason."""


def _out(run: Executor, node: str, argv: list[str]) -> str:
    res = run(node, argv)
    if res.rc != 0:
        msg = (res.err or res.out).strip().splitlines()
        raise CheckFailed(f"{node}: {' '.join(argv)} exited {res.rc}: {msg[0] if msg else ''}")
    return res.out


def _json(run: Executor, node: str, argv: list[str]):
    out = _out(run, node, argv)
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise CheckFailed(f"{node}: {' '.join(argv)} gave invalid JSON: {exc}") from exc


def _ping(run: Executor, node: str, ip: str) -> bool:
    return run(node, ["ping", "-c", "1", "-W", "2", ip]).rc == 0


def check_sw1_vlans(run: Executor) -> str:
    ports = {
        p["ifname"]: p.get("vlans", []) for p in _json(run, "sw1", ["bridge", "-j", "vlan", "show"])
    }
    bad = []
    for port, want in SW1_VLANS.items():
        got = {
            (v["vlan"], "PVID" in v.get("flags", []), "Egress Untagged" in v.get("flags", []))
            for v in ports.get(port, [])
        }
        if got != want:
            bad.append(f"{port} has {sorted(got)}, want {sorted(want)}")
    if bad:
        raise CheckFailed("; ".join(bad))
    return "eth1 trunk 10,20,30; eth2 V10, eth3 V20, eth4-6 V30 access"


def check_fw_addrs(run: Executor) -> str:
    ifaces = {i["ifname"]: i for i in _json(run, "fw", ["ip", "-j", "addr", "show"])}
    bad = []
    for name, want in FW_ADDRS.items():
        iface = ifaces.get(name)
        if iface is None:
            bad.append(f"{name} missing")
            continue
        addrs = {
            f"{a['local']}/{a['prefixlen']}"
            for a in iface.get("addr_info", [])
            if a.get("family") == "inet"
        }
        if iface.get("operstate") != "UP" or want not in addrs:
            bad.append(f"{name} is {iface.get('operstate')} with {sorted(addrs)}, want UP {want}")
    if bad:
        raise CheckFailed("; ".join(bad))
    return "eth1.10, eth1.20, eth1.30, eth2 UP with their addresses"


def check_default_routes(run: Executor) -> str:
    bad = []
    for node, gw in GATEWAYS.items():
        try:
            routes = _json(run, node, ["ip", "-j", "route", "show", "default"])
        except CheckFailed as exc:
            bad.append(str(exc))
            continue
        got = [(r.get("gateway"), r.get("dev")) for r in routes]
        if got != [(gw, "eth1")]:
            bad.append(f"{node} default {got}, want via {gw} dev eth1")
    if bad:
        raise CheckFailed("; ".join(bad))
    return f"{', '.join(GATEWAYS)} default via their gateway on eth1"


def check_pings(run: Executor) -> str:
    bad = [f"{node} -> {ip}" for node, ip in PINGS_OK if not _ping(run, node, ip)]
    if bad:
        raise CheckFailed("no reply: " + ", ".join(bad))
    return f"{len(PINGS_OK)} pings answered"


def check_guest_isolation(run: Executor) -> str:
    node, ip = PING_BLOCKED
    if _ping(run, node, ip):
        raise CheckFailed(f"{node} -> {ip} got a reply, guest must not reach services")
    doc = _json(
        run, "fw", ["nft", "-j", "list", "counter", "inet", "filter", "guest_to_services_drop"]
    )
    packets = [i["counter"]["packets"] for i in doc.get("nftables", []) if "counter" in i]
    if not packets or packets[0] <= 0:
        raise CheckFailed(f"guest_to_services_drop counter is {packets}, want > 0")
    return f"{node} -> {ip} dropped, guest_to_services_drop = {packets[0]} packets"


def check_redirect_rule(run: Executor) -> str:
    if "redirect to :3129" not in _out(run, "fw", ["nft", "list", "ruleset"]):
        raise CheckFailed("no 'redirect to :3129' rule in fw's ruleset")
    return "fw redirects tcp/443 to :3129"


def check_hosts(run: Executor) -> str:
    # ahostsv4, not hosts: `getent hosts` asks for IPv6 first, misses /etc/hosts and then
    # waits ~24 s on Docker's resolver, which has no way out once eth0 lost the default route.
    fields = _out(run, "client1", ["getent", "ahostsv4", "good.ext.test"]).split()
    if not fields or fields[0] != "203.0.113.10":
        raise CheckFailed(f"good.ext.test resolves to {fields[:1]}, want 203.0.113.10")
    return "client1 resolves good.ext.test to 203.0.113.10"


NET_CHECKS = [
    ("1 sw1 vlans", check_sw1_vlans),
    ("2 fw interfaces", check_fw_addrs),
    ("3 default routes", check_default_routes),
    ("4 reachability", check_pings),
    ("5 guest isolation", check_guest_isolation),
    ("6 interception rule", check_redirect_rule),
    ("7 name resolution", check_hosts),
]


def run_checks(run: Executor, checks) -> list[Check]:
    results = []
    for name, fn in checks:
        try:
            results.append(Check(name, True, fn(run)))
        except CheckFailed as exc:
            results.append(Check(name, False, str(exc)))
        except (KeyError, TypeError, AttributeError, IndexError) as exc:
            results.append(Check(name, False, f"unexpected output: {exc!r}"))
    return results


def wait_ready(
    run: Executor,
    timeout: float,
    nodes=NODES,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    interval: float = 2.0,
) -> list[str]:
    """Poll each node for /tmp/ready. Returns the nodes still not ready (empty = all ready)."""
    deadline = clock() + timeout
    pending = list(nodes)
    while True:
        pending = [n for n in pending if run(n, ["test", "-f", "/tmp/ready"]).rc != 0]
        if not pending or clock() >= deadline:
            return pending
        sleep(interval)


# PROJECT_SPEC phase 5: probe every persona from noc (services zone: routed, never
# intercepted). (verified, verify_code, http_status); None status means don't care.
PUB_ROOT = "/lab/pki/pub-root.crt"
PUB_ISSUING = "/lab/pki/pub-issuing.crt"
WEB_PERSONAS = {
    "good": (True, None, 200),
    "bank": (True, None, 200),
    "pinned": (True, None, 200),
    "blocked": (True, None, 200),
    "revoked": (True, None, 200),  # plain TLS clients don't check revocation
    "victim-a": (True, None, 200),
    "victim-b": (True, None, 200),
    "expired": (False, 10, None),
    "wronghost": (False, 62, None),
    "selfsigned": (False, 18, None),
    "incomplete": (False, 20, None),
    "mtls": (True, None, 400),  # no client cert: nginx answers 400
}


def probe_from(run: Executor, node: str, host: str, *extra: str) -> dict:
    """Run `tlslab probe tls` on a lab node and return its JSON (exit 1 still has JSON)."""
    argv = ["tlslab", "probe", "tls", "--host", host, *extra]
    res = run(node, argv)
    try:
        doc = json.loads(res.out)
    except json.JSONDecodeError as exc:
        msg = (res.err or res.out).strip().splitlines()
        raise CheckFailed(
            f"{node}: probe {host} exited {res.rc}: {msg[0] if msg else exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise CheckFailed(f"{node}: probe {host} gave {type(doc).__name__}, want an object")
    return doc


def check_persona(run: Executor, name: str) -> str:
    host = f"{name}.ext.test"
    verified, code, status = WEB_PERSONAS[name]
    r = probe_from(run, "noc", host, "--cafile", PUB_ROOT)
    got = (r.get("verified"), r.get("verify_code"), r.get("http_status"))
    bad = []
    if r.get("error"):
        bad.append(f"error {r['error']}")
    if got[:2] != (verified, code) or (status is not None and got[2] != status):
        bad.append(
            f"verified={got[0]} code={got[1]} status={got[2]}, want {verified}/{code}/{status}"
        )
    if r.get("subject_cn") != host:
        bad.append(f"served CN {r.get('subject_cn')}")
    if bad:
        raise CheckFailed(f"{host}: " + "; ".join(bad))
    return f"verified={got[0]} code={got[1]} status={got[2]} issuer={r.get('issuer_cn')}"


def check_aia(run: Executor) -> str:
    cmd = "curl -fsS http://pki.ext.test/pub-issuing.crt | openssl x509 -inform DER -noout -subject"
    out = _out(run, "noc", ["sh", "-c", cmd])
    if "Lab Public Issuing CA 1" not in out:
        raise CheckFailed(f"AIA cert subject is {out.strip()!r}")
    return "pub-issuing.crt is DER: " + out.strip()


def check_crl(run: Executor) -> str:
    cmd = "curl -fsS http://pki.ext.test/pub-issuing.crl | openssl crl -inform DER -noout -text"
    serials = _out(run, "noc", ["sh", "-c", cmd]).count("Serial Number:")
    if serials != 1:
        raise CheckFailed(f"CRL lists {serials} serials, want 1 (revoked.ext.test)")
    return "pub-issuing.crl is DER and lists 1 serial"


def check_ocsp(run: Executor, name: str, want: str) -> str:
    serial = probe_from(run, "noc", f"{name}.ext.test", "--cafile", PUB_ROOT).get("serial")
    if not isinstance(serial, str) or not serial.startswith("0x"):
        raise CheckFailed(f"no serial for {name}.ext.test: {serial!r}")
    res = run(
        "noc",
        ["openssl", "ocsp", "-issuer", PUB_ISSUING, "-serial", serial, "-url", "http://ocsp.ext.test",
         "-CAfile", PUB_ROOT, "-verify_other", PUB_ISSUING],
    )  # fmt: skip
    status = next(
        (ln.split(":", 1)[1].strip() for ln in res.out.splitlines() if ln.startswith(serial + ":")),
        None,
    )
    if res.rc != 0 or "Response verify OK" not in res.err or status != want:
        msg = (res.err or res.out).strip().splitlines()
        raise CheckFailed(
            f"{name}.ext.test {serial}: status {status}, want {want} ({msg[0] if msg else res.rc})"
        )
    return f"{name}.ext.test {serial}: {status}, responder signature verified"


WEB_CHECKS = [
    *[(f"{name}.ext.test", lambda run, n=name: check_persona(run, n)) for name in WEB_PERSONAS],
    ("AIA", check_aia),
    ("CRL", check_crl),
    ("OCSP good", lambda run: check_ocsp(run, "good", "good")),
    ("OCSP revoked", lambda run: check_ocsp(run, "revoked", "revoked")),
]
