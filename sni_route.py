"""Route transparent-mode connections using the TLS SNI (no original-dst needed)."""
from mitmproxy import tls


def tls_clienthello(data: tls.ClientHelloData) -> None:
    sni = data.client_hello.sni
    if sni:
        port = 443
        try:
            port = data.context.server.address[1] or 443
        except Exception:
            pass
        data.context.server.address = (sni, port)
        data.context.server.sni = sni
