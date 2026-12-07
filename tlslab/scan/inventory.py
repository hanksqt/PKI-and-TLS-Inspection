"""Load the scanner inventory (lab/nodes/noc/inventory.yaml). Every problem is reported at once."""

from datetime import timedelta
from pathlib import Path

import yaml

from tlslab.durations import parse_duration
from tlslab.errors import BadInputError
from tlslab.policy.loader import valid_hostname
from tlslab.scan.models import CrlSpec, Inventory, Target

TOP = ("defaults", "trust", "revocation", "targets", "crls")
DEFAULT_KEYS = ("port", "warn_before", "critical_before", "max_validity")
TARGET_KEYS = ("host", "port", "tags", "warn_before", "critical_before", "max_validity")
CRL_KEYS = ("url", "issuer", "warn_before", "critical_before")


class _Loader:
    def __init__(self):
        self.problems: list[str] = []

    def bad(self, path: str, message: str) -> None:
        self.problems.append(f"{path}: {message}")

    def mapping(self, value, path: str, allowed) -> dict:
        if not isinstance(value, dict):
            self.bad(path, f"want a mapping, got {type(value).__name__}")
            return {}
        for key in value:
            if key not in allowed:
                self.bad(f"{path}.{key}", "unknown key")
        return value

    def duration(self, data: dict, key: str, path: str, default: timedelta | None) -> timedelta:
        if key not in data:
            if default is None:
                self.bad(f"{path}.{key}", "required")
                return timedelta(0)
            return default
        try:
            return parse_duration(data[key])
        except ValueError as exc:
            self.bad(f"{path}.{key}", str(exc))
            return timedelta(0)

    def port(self, data: dict, path: str, default: int) -> int:
        port = data.get("port", default)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
            self.bad(f"{path}.port", f"invalid port {port!r}")
            return default
        return port

    def flag(self, data: dict, key: str, path: str, default: bool) -> bool:
        value = data.get(key, default)
        if not isinstance(value, bool):
            self.bad(f"{path}.{key}", "want true or false")
            return default
        return value

    def paths(self, data: dict, key: str, path: str, required: bool) -> tuple[str, ...]:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(
            isinstance(v, str) and v.startswith("/") for v in value
        ):
            self.bad(f"{path}.{key}", "want a list of absolute paths")
            return ()
        if required and not value:
            self.bad(f"{path}.{key}", "need at least one")
        return tuple(value)

    def windows(self, path: str, warn: timedelta, critical: timedelta) -> None:
        if critical > warn:
            self.bad(path, "critical_before is longer than warn_before")

    def load(self, data, source: str) -> Inventory | None:
        top = self.mapping(data, "<file>", TOP)
        defaults = self.mapping(top.get("defaults", {}), "defaults", DEFAULT_KEYS)
        d_port = self.port(defaults, "defaults", 443)
        d_warn = self.duration(defaults, "warn_before", "defaults", timedelta(days=30))
        d_crit = self.duration(defaults, "critical_before", "defaults", timedelta(days=7))
        d_max = self.duration(defaults, "max_validity", "defaults", timedelta(days=398))

        trust = self.mapping(
            top.get("trust", {}), "trust", ("anchors", "intermediates", "fetch_aia")
        )
        anchors = self.paths(trust, "anchors", "trust", required=True)
        intermediates = self.paths(trust, "intermediates", "trust", required=False)
        fetch_aia = self.flag(trust, "fetch_aia", "trust", True)

        rev = self.mapping(top.get("revocation", {}), "revocation", ("ocsp", "crl", "timeout"))
        ocsp = self.flag(rev, "ocsp", "revocation", True)
        crl = self.flag(rev, "crl", "revocation", True)
        timeout = self.duration(rev, "timeout", "revocation", timedelta(seconds=3))
        if timeout <= timedelta(0):
            self.bad("revocation.timeout", "must be positive")

        targets = []
        raw = top.get("targets")
        if not isinstance(raw, list) or not raw:
            self.bad("targets", "want a non-empty list")
            raw = []
        for i, item in enumerate(raw):
            path = f"targets[{i}]"
            t = self.mapping(item, path, TARGET_KEYS)
            host = t.get("host")
            if not (isinstance(host, str) and valid_hostname(host) and not host.startswith("*.")):
                self.bad(f"{path}.host", f"invalid host {host!r}")
                continue
            tags = t.get("tags", [])
            if not isinstance(tags, list) or not all(isinstance(x, str) and x for x in tags):
                self.bad(f"{path}.tags", "want a list of strings")
                tags = []
            warn = self.duration(t, "warn_before", path, d_warn)
            crit = self.duration(t, "critical_before", path, d_crit)
            self.windows(path, warn, crit)
            targets.append(
                Target(
                    host,
                    self.port(t, path, d_port),
                    tuple(tags),
                    warn,
                    crit,
                    self.duration(t, "max_validity", path, d_max),
                )
            )
        keys = [t.key for t in targets]
        for dup in sorted({k for k in keys if keys.count(k) > 1}):
            self.bad("targets", f"duplicate target {dup}")

        crls = []
        raw = top.get("crls", [])
        if not isinstance(raw, list):
            self.bad("crls", "want a list")
            raw = []
        for i, item in enumerate(raw):
            path = f"crls[{i}]"
            c = self.mapping(item, path, CRL_KEYS)
            url, issuer = c.get("url"), c.get("issuer")
            if not (isinstance(url, str) and url.startswith("http://")):
                self.bad(f"{path}.url", f"want an http:// URL, got {url!r}")
                continue
            if not (isinstance(issuer, str) and issuer.startswith("/")):
                self.bad(f"{path}.issuer", "want an absolute path")
                continue
            warn = self.duration(c, "warn_before", path, None)
            crit = self.duration(c, "critical_before", path, None)
            self.windows(path, warn, crit)
            crls.append(CrlSpec(url, issuer, warn, crit))
        urls = [c.url for c in crls]
        for dup in sorted({u for u in urls if urls.count(u) > 1}):
            self.bad("crls", f"duplicate CRL {dup}")

        if self.problems:
            return None
        return Inventory(
            source,
            anchors,
            intermediates,
            fetch_aia,
            ocsp,
            crl,
            timeout.total_seconds(),
            tuple(targets),
            tuple(crls),
        )


def load_inventory(text: str, source: str = "<inventory>") -> Inventory:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BadInputError(f"{source}: not valid YAML: {exc}") from exc
    loader = _Loader()
    inventory = loader.load(data, source)
    if inventory is None:
        raise BadInputError(f"{source}: " + "; ".join(loader.problems))
    return inventory


def load_inventory_file(path: str) -> Inventory:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BadInputError(f"cannot read {path}: {exc.strerror or exc}") from exc
    return load_inventory(text, path)
