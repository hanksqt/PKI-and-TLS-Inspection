"""Certificate factory for unit tests. Everything is made fresh per session, nothing on disk."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID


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
        """A cert for `cn`, self-signed unless `issuer` (cert, key) is given. Carries the key
        identifiers and CA key usage the web PKI profile in cryptography's path builder wants."""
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
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        if issuer:
            aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key())
            builder = builder.add_extension(aki, critical=False)
        if ca:
            usage = x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            )
            builder = builder.add_extension(usage, critical=True)
        for ext in extensions:
            builder = builder.add_extension(ext, critical=False)
        return builder.sign(signing_key, hashes.SHA256()), key


@pytest.fixture(scope="session")
def certs():
    return CertFactory()


INTER_URL = "http://pki.scan.test/inter.der"
CRL_URL = "http://pki.scan.test/inter.crl"
OCSP_URL = "http://ocsp.scan.test"


def aia_ext(
    ocsp: str | None = None, ca_issuers: str | None = None
) -> x509.AuthorityInformationAccess:
    items = []
    if ocsp:
        items.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp)
            )
        )
    if ca_issuers:
        items.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(ca_issuers)
            )
        )
    return x509.AuthorityInformationAccess(items)


def cdp_ext(url: str) -> x509.CRLDistributionPoints:
    point = x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)
    return x509.CRLDistributionPoints([point])


class ScanPki:
    """Root, issuing CA and leaves with AIA and CDP pointers, for the scanner tests."""

    def __init__(self, certs: CertFactory):
        self.certs = certs
        since = datetime.now(UTC) - timedelta(days=1000)  # older than any leaf the tests make
        self.root = certs.make("Scan Root CA", ca=True, not_before=since)
        self.inter = certs.make("Scan Issuing CA", issuer=self.root, ca=True, not_before=since)

    def leaf(
        self,
        host="www.scan.test",
        sans=None,
        ocsp=OCSP_URL,
        ca_issuers=INTER_URL,
        crl=CRL_URL,
        **kw,
    ):
        extensions = list(kw.pop("extensions", ()))
        if ocsp or ca_issuers:
            extensions.append(aia_ext(ocsp, ca_issuers))
        if crl:
            extensions.append(cdp_ext(crl))
        return self.certs.make(
            host,
            sans=[host] if sans is None else sans,
            issuer=kw.pop("issuer", self.inter),
            extensions=tuple(extensions),
            **kw,
        )


@pytest.fixture(scope="session")
def scan_pki(certs):
    return ScanPki(certs)
