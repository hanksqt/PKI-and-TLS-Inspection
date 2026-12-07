"""Builds both PKIs with the real openssl binary and checks them with cryptography.

The scripts resolve every path from their own location, so they run from a copy
of the repo layout in a temp dir and never touch the real pki/out or build/.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

pytestmark = pytest.mark.openssl

REPO = Path(__file__).resolve().parent.parent
PERSONAS = [
    "good",
    "bank",
    "pinned",
    "mtls",
    "blocked",
    "incomplete",
    "revoked",
    "wronghost",
    "expired",
    "victim-a",
    "victim-b",
    "selfsigned",
]
SECRET_KEYS = ["corp-root.key", "pub-root.key", "pub-issuing.key"]


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl binary not found")
    root = tmp_path_factory.mktemp("repo")
    for rel in ["scripts/build_pki.sh", "scripts/stage_pki.sh", "pki/openssl/ca.cnf"]:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / rel, root / rel)
    env = {k: v for k, v in os.environ.items() if k != "PKI_OUT"}  # build into the temp repo
    for script in ["build_pki.sh", "stage_pki.sh"]:
        subprocess.run(["bash", str(root / "scripts" / script)], check=True, env=env)
    return root


def cert(lab, rel):
    return x509.load_pem_x509_certificate((lab / "pki/out" / rel).read_bytes())


@pytest.mark.parametrize("name", PERSONAS)
def test_persona_has_cert_key_and_chain(lab, name):
    out = lab / "pki/out"
    leaf = cert(lab, f"certs/{name}.ext.test.crt")
    cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    assert [a.value for a in cn] == [f"{name}.ext.test"]
    assert (out / f"private/{name}.ext.test.key").is_file()
    assert (lab / f"build/pki/web-ext/{name}.ext.test.fullchain.pem").is_file()


def test_wronghost_san_is_other(lab):
    san = cert(lab, "certs/wronghost.ext.test.crt").extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    )
    assert san.value.get_values_for_type(x509.DNSName) == ["other.ext.test"]


def test_corp_issuing_is_name_constrained(lab):
    nc = cert(lab, "corp-issuing.crt").extensions.get_extension_for_class(x509.NameConstraints)
    assert nc.critical
    assert nc.value.permitted_subtrees == [x509.DNSName("corp.test")]
    assert nc.value.excluded_subtrees is None


def test_corp_inspect_path_length_zero(lab):
    bc = cert(lab, "corp-inspect.crt").extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.value.ca
    assert bc.value.path_length == 0


def test_crl_lists_only_revoked_with_key_compromise(lab):
    crl = x509.load_pem_x509_crl((lab / "pki/out/pub-issuing.crl.pem").read_bytes())
    entries = list(crl)
    assert len(entries) == 1
    assert entries[0].serial_number == cert(lab, "certs/revoked.ext.test.crt").serial_number
    reason = entries[0].extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise


def test_crl_signed_by_pub_issuing(lab):
    crl = x509.load_pem_x509_crl((lab / "pki/out/pub-issuing.crl.pem").read_bytes())
    assert crl.is_signature_valid(cert(lab, "pub-issuing.crt").public_key())


def test_staging_never_copies_root_or_pub_issuing_keys(lab):
    secrets = {(lab / "pki/out/private" / k).read_bytes() for k in SECRET_KEYS}
    staged = [p for p in (lab / "build").rglob("*") if p.is_file()]
    assert staged, "stage_pki.sh staged nothing"
    for path in staged:
        assert path.name not in SECRET_KEYS, path
        assert path.read_bytes() not in secrets, f"{path} is a copy of a root or issuing key"
