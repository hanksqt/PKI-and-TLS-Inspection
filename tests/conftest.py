"""Certificate factory for unit tests. Everything is made fresh per session, nothing on disk."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class CertFactory:
    def __init__(self):
        self.serial = 0x1000

    def make(
        self,
        cn: str,
        sans: list[str] | None = None,
        issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None = None,
        not_before: datetime | None = None,
        not_after: datetime | None = None,
        ca: bool = False,
        extensions: tuple[x509.ExtensionType, ...] = (),
        key: ec.EllipticCurvePrivateKey | None = None,
    ) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        """A cert for `cn`, self-signed unless `issuer` (cert, key) is given."""
        key = key or ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        issuer_name, signing_key = (issuer[0].subject, issuer[1]) if issuer else (subject, key)
        self.serial += 1
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_name)
            .public_key(key.public_key())
            .serial_number(self.serial)
            .not_valid_before(not_before or now - timedelta(days=1))
            .not_valid_after(not_after or now + timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if sans:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
            )
        for ext in extensions:
            builder = builder.add_extension(ext, critical=False)
        return builder.sign(signing_key, hashes.SHA256()), key


@pytest.fixture(scope="session")
def certs():
    return CertFactory()
