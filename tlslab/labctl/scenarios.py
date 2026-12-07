"""Load and validate verify/scenarios.yaml (PROJECT_SPEC 2.8 as data)."""

import re
from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml

from tlslab.errors import BadInputError
from tlslab.policy.loader import valid_hostname
from tlslab.probe.tls import ProbeResult, split_proxy
from tlslab.scan.models import CODES, SEVERITIES

GROUPS = ("core", "routing", "break", "slow")
MODES = ("explicit", "intercept")
ID = re.compile(r"[A-Z][0-9]{2}")
NODE = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
NAME = re.compile(r"[a-z][a-z0-9_]{0,40}")
PROBE_KEYS = (
    "from",
    "host",
    "port",
    "pin_file",
    "client_cert",
    "client_key",
    "direct",
    "save_as",
    "path",
)
NET_KEYS = ("from", "host", "port", "timeout")
SQUID_KEYS = ("bump", "cert_errors_contains", "absent")
PROBE_FIELDS = tuple(f.name for f in fields(ProbeResult))
PROBE_EXPECT_KEYS = (*PROBE_FIELDS, "body_contains", "serial_differs_from", "squid")
NET_EXPECT_KEYS = ("connected", "counter_increases")
SCENARIO_KEYS = (
    "id",
    "title",
    "group",
    "modes",
    "probe",
    "tcp_connect",
    "udp_send",
    "expect",
    "steps",
    "cleanup",
)
STEP_KINDS = ("probe", "tcp_connect", "udp_send", "host", "node", "apply_policy")


@dataclass(frozen=True)
class ProbeSpec:
    node: str
    host: str
    port: int = 443
    pin_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    direct: bool = False
    save_as: str | None = None
    path: str = "/"


@dataclass(frozen=True)
class NetSpec:
    node: str
    host: str
    port: int
    timeout: float = 3


@dataclass(frozen=True)
class Eventually:
    timeout: float
    interval: float
    record: str | None = None


@dataclass(frozen=True)
class Step:
    kind: str  # one of STEP_KINDS
    probe: ProbeSpec | None = None
    net: NetSpec | None = None
    expect: dict = field(default_factory=dict)
    eventually: Eventually | None = None
    command: str | None = None  # host: laptop command; node: shell command in the container
    node: str | None = None
    policy: str | None = None
    scan_expect: dict | None = None  # node: the command prints a scan report to check


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    group: str
    modes: tuple[str, ...]
    steps: tuple[Step, ...]
    cleanup: tuple[Step, ...] = ()


@dataclass(frozen=True)
class Suite:
    proxy: str
    scenarios: tuple[Scenario, ...]


class _Loader:
    def __init__(self):
        self.problems: list[str] = []

    def bad(self, path: str, message: str) -> None:
        self.problems.append(f"{path}: {message}")

    def mapping(self, value, path: str, allowed) -> dict | None:
        if not isinstance(value, dict):
            self.bad(path, f"want a mapping, got {type(value).__name__}")
            return None
        for key in value:
            if key not in allowed:
                self.bad(f"{path}.{key}", "unknown key")
        return value

    def text(self, data: dict, key: str, path: str, pattern=None, required=True) -> str | None:
        value = data.get(key)
        if value is None and not required:
            return None
        if not isinstance(value, str) or not value or (pattern and not pattern.fullmatch(value)):
            self.bad(f"{path}.{key}", f"invalid {key}: {value!r}")
            return None
        return value

    def number(self, data: dict, key: str, path: str, default, kind=float):
        value = data.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
            self.bad(f"{path}.{key}", f"want a positive number, got {value!r}")
            return default
        return kind(value)

    def host(self, data: dict, path: str) -> str | None:
        host = data.get("host")
        ip_like = isinstance(host, str) and re.fullmatch(r"[0-9.]+", host)
        if not (valid_hostname(host) and not str(host).startswith("*.")) and not ip_like:
            self.bad(f"{path}.host", f"invalid host {host!r}")
            return None
        return host

    def probe(self, value, path: str) -> ProbeSpec | None:
        data = self.mapping(value, path, PROBE_KEYS)
        if data is None:
            return None
        node = self.text(data, "from", path, NODE)
        host = self.host(data, path)
        port = self.number(data, "port", path, 443, int)
        files = {
            k: self.text(data, k, path, required=False)
            for k in ("pin_file", "client_cert", "client_key")
        }
        if (files["client_cert"] is None) != (files["client_key"] is None):
            self.bad(path, "client_cert and client_key go together")
        direct = data.get("direct", False)
        if not isinstance(direct, bool):
            self.bad(f"{path}.direct", "want true or false")
        save_as = self.text(data, "save_as", path, NAME, required=False)
        req_path = data.get("path", "/")
        if not isinstance(req_path, str) or not req_path.startswith("/"):
            self.bad(f"{path}.path", f"invalid path {req_path!r}")
        if node is None or host is None:
            return None
        return ProbeSpec(
            node, host, port, direct=direct is True, save_as=save_as, path=str(req_path), **files
        )

    def net(self, value, path: str) -> NetSpec | None:
        data = self.mapping(value, path, NET_KEYS)
        if data is None:
            return None
        node = self.text(data, "from", path, NODE)
        host = self.host(data, path)
        port = self.number(data, "port", path, 443, int)
        timeout = self.number(data, "timeout", path, 3)
        return None if node is None or host is None else NetSpec(node, host, port, timeout)

    def expect(self, value, path: str, kind: str) -> dict:
        allowed = PROBE_EXPECT_KEYS if kind == "probe" else NET_EXPECT_KEYS
        data = self.mapping(value, path, allowed)
        if data is None:
            return {}
        if not data:
            self.bad(path, "expect is empty")
        if "squid" in data:
            squid = self.mapping(data["squid"], f"{path}.squid", SQUID_KEYS)
            if squid is not None and not squid:
                self.bad(f"{path}.squid", "squid is empty")
            if squid and squid.get("absent") not in (None, True):
                self.bad(f"{path}.squid.absent", "want true")
        if "counter_increases" in data and not (
            isinstance(data["counter_increases"], str) and NAME.fullmatch(data["counter_increases"])
        ):
            self.bad(f"{path}.counter_increases", "want an nft counter name")
        return data

    def scan_expect(self, value, path: str) -> dict | None:
        """{crl: URL or target: KEY, code: CODE, severity: optional}"""
        data = self.mapping(value, path, ("crl", "target", "code", "severity"))
        if data is None:
            return None
        if ("crl" in data) == ("target" in data):
            self.bad(path, "want exactly one of crl or target")
        if data.get("code") not in CODES:
            self.bad(f"{path}.code", f"unknown finding code {data.get('code')!r}")
        if "severity" in data and data["severity"] not in SEVERITIES:
            self.bad(f"{path}.severity", f"want one of {', '.join(SEVERITIES)}")
        return data

    def eventually(self, value, path: str) -> Eventually | None:
        data = self.mapping(value, path, ("timeout", "interval", "record"))
        if data is None:
            return None
        return Eventually(
            self.number(data, "timeout", path, 60),
            self.number(data, "interval", path, 2),
            self.text(data, "record", path, NAME, required=False),
        )

    def step(self, value, path: str) -> Step | None:
        if not isinstance(value, dict):
            self.bad(path, "want a mapping")
            return None
        kinds = [k for k in STEP_KINDS if k in value]
        if len(kinds) != 1:
            self.bad(path, f"want exactly one of {', '.join(STEP_KINDS)}, got {kinds or 'none'}")
            return None
        kind = kinds[0]
        extra = {
            "probe": ("expect", "eventually"),
            "tcp_connect": ("expect",),
            "udp_send": ("expect",),
        }
        extra = extra.get(kind, ("scan_expect",) if kind == "node" else ())
        for key in value:
            if key not in (kind, *extra):
                self.bad(f"{path}.{key}", "unknown key")
        if kind == "probe":
            probe = self.probe(value["probe"], f"{path}.probe")
            expect = (
                self.expect(value["expect"], f"{path}.expect", "probe") if "expect" in value else {}
            )
            ev = (
                self.eventually(value["eventually"], f"{path}.eventually")
                if "eventually" in value
                else None
            )
            if ev and not expect:
                self.bad(path, "eventually needs an expect")
            return Step("probe", probe=probe, expect=expect, eventually=ev)
        if kind in ("tcp_connect", "udp_send"):
            if "eventually" in value:
                self.bad(f"{path}.eventually", f"not supported for {kind}")
            net = self.net(value[kind], f"{path}.{kind}")
            return Step(
                kind, net=net, expect=self.expect(value.get("expect"), f"{path}.expect", kind)
            )
        if kind == "node":
            data = self.mapping(value["node"], f"{path}.node", ("name", "cmd"))
            if data is None:
                return None
            return Step(
                "node",
                node=self.text(data, "name", f"{path}.node", NODE),
                command=self.text(data, "cmd", f"{path}.node"),
                scan_expect=self.scan_expect(value["scan_expect"], f"{path}.scan_expect")
                if "scan_expect" in value
                else None,
            )
        command = value[kind]
        if not isinstance(command, str) or not command.strip():
            self.bad(f"{path}.{kind}", "want a non-empty string")
            return None
        return Step(kind, command=command) if kind == "host" else Step(kind, policy=command)

    def scenario(self, value, path: str) -> Scenario | None:
        data = self.mapping(value, path, SCENARIO_KEYS)
        if data is None:
            return None
        sid = self.text(data, "id", path, ID)
        title = self.text(data, "title", path)
        group = data.get("group")
        if group not in GROUPS:
            self.bad(f"{path}.group", f"{group!r} not in {', '.join(GROUPS)}")
        modes = data.get("modes", [])
        if (
            not isinstance(modes, list)
            or not all(m in MODES for m in modes)
            or len(set(modes)) != len(modes)
        ):
            self.bad(f"{path}.modes", f"want a list of {', '.join(MODES)}")
            modes = []
        single = [k for k in ("probe", "tcp_connect", "udp_send") if k in data]
        if len(single) + ("steps" in data) != 1:
            self.bad(path, "want exactly one of probe, tcp_connect, udp_send or steps")
            return None
        if single:
            if "expect" not in data:
                self.bad(path, f"{single[0]} needs an expect")
            steps = [
                self.step({single[0]: data[single[0]], "expect": data.get("expect", {})}, path)
            ]
        else:
            if "expect" in data:
                self.bad(f"{path}.expect", "put expect inside the step")
            raw = data["steps"]
            if not isinstance(raw, list) or not raw:
                self.bad(f"{path}.steps", "want a non-empty list")
                raw = []
            steps = [self.step(s, f"{path}.steps[{i}]") for i, s in enumerate(raw)]
        cleanup_raw = data.get("cleanup", [])
        if not isinstance(cleanup_raw, list):
            self.bad(f"{path}.cleanup", "want a list")
            cleanup_raw = []
        cleanup = [self.step(s, f"{path}.cleanup[{i}]") for i, s in enumerate(cleanup_raw)]
        for i, step in enumerate(cleanup):
            if step and step.kind not in ("host", "node", "apply_policy"):
                self.bad(
                    f"{path}.cleanup[{i}]", "cleanup runs host, node or apply_policy steps only"
                )
        if None in steps or None in cleanup or sid is None or title is None or group not in GROUPS:
            return None
        return Scenario(sid, title, group, tuple(modes), tuple(steps), tuple(cleanup))

    def suite(self, data) -> Suite | None:
        top = self.mapping(data, "<file>", ("defaults", "scenarios"))
        if top is None:
            return None
        defaults = self.mapping(top.get("defaults", {}), "defaults", ("proxy",)) or {}
        proxy = defaults.get("proxy", "proxy.corp.test:3128")
        try:
            split_proxy(proxy if isinstance(proxy, str) else "")
        except ValueError as exc:
            self.bad("defaults.proxy", str(exc))
        raw = top.get("scenarios")
        if not isinstance(raw, list) or not raw:
            self.bad("scenarios", "want a non-empty list")
            return None
        scenarios = [self.scenario(s, f"scenarios[{i}]") for i, s in enumerate(raw)]
        ids = [s.id for s in scenarios if s]
        for sid in sorted({i for i in ids if ids.count(i) > 1}):
            self.bad("scenarios", f"duplicate id {sid}")
        self.check_saved_names(scenarios)
        return Suite(str(proxy), tuple(s for s in scenarios if s))

    def check_saved_names(self, scenarios) -> None:
        for s in scenarios:
            if s is None:
                continue
            saved: set[str] = set()
            for step in s.steps:
                ref = step.expect.get("serial_differs_from")
                if ref is not None and ref not in saved:
                    self.bad(s.id, f"serial_differs_from {ref!r} has no earlier save_as")
                if step.probe and step.probe.save_as:
                    saved.add(step.probe.save_as)


def load_suite(text: str) -> Suite:
    """Parse and validate. Raises BadInputError listing every problem."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BadInputError(f"scenarios: not valid YAML: {exc}") from exc
    loader = _Loader()
    suite = loader.suite(data)
    if loader.problems or suite is None:
        raise BadInputError("scenarios: " + "; ".join(loader.problems or ["invalid"]))
    return suite


def load_suite_file(path: str) -> Suite:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BadInputError(
            f"cannot read {path}: {exc.strerror or exc} (run from the repo root)"
        ) from exc
    return load_suite(text)
