"""Network edges for the scanner: the server's raw chain over TLS, and plain HTTP GETs."""

import socket
import ssl
import urllib.request

from tlslab.errors import TlslabError

MAX_BODY = 4 * 1024 * 1024  # a CRL for a busy CA can be a few MiB


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def require_unverified_chain() -> None:
    if not hasattr(ssl.SSLSocket, "get_unverified_chain"):
        raise TlslabError(
            "the scanner needs Python 3.13 or newer (ssl.SSLSocket.get_unverified_chain)"
        )


def tls_chain(host: str, port: int, timeout: float) -> tuple[list[bytes], str | None]:
    """Everything the server sends, unverified: (DER certs leaf first, TLS version).
    Raises OSError (ssl.SSLError included) when the server can't be reached or talked to."""
    require_unverified_chain()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # judge the chain ourselves, after the handshake
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        ctx.wrap_socket(sock, server_hostname=host) as tls,
    ):
        chain = [bytes(c) for c in tls.get_unverified_chain() or []]
        return chain, tls.version()


def http_get(url: str, timeout: float) -> bytes:
    if not url.lower().startswith("http://"):
        raise ValueError(f"only http:// URLs are fetched, not {url[:60]}")
    with _OPENER.open(url, timeout=timeout) as resp:
        data = resp.read(MAX_BODY + 1)
    if len(data) > MAX_BODY:
        raise ValueError(f"{url}: response over {MAX_BODY} bytes")
    return data
