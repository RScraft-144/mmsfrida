import json, time, os
OUT = os.path.expanduser("~/mms_capture2/capture.jsonl")
def _w(rec):
    try:
        with open(OUT, "a") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass
def request(flow):
    _w({"phase": "request", "ts": time.strftime("%H:%M:%S"),
        "method": flow.request.method, "url": flow.request.pretty_url,
        "req_headers": dict(flow.request.headers),
        "req_body": (flow.request.get_text(strict=False) or "")[:6000]})
def response(flow):
    _w({"phase": "response", "ts": time.strftime("%H:%M:%S"),
        "url": flow.request.pretty_url,
        "status": flow.response.status_code,
        "resp_headers": dict(flow.response.headers),
        "resp_body": (flow.response.get_text(strict=False) or "")[:6000]})
def tls_clienthello(data):
    sni = None
    try:
        sni = data.client_hello.sni
    except Exception:
        pass
    _w({"phase": "tls_clienthello", "ts": time.strftime("%H:%M:%S"),
        "sni": sni, "alpn": list(getattr(data.client_hello, "alpn_protocols", []) or [])})
def tls_failed_client(data):
    sni = None
    err = ""
    try:
        sni = data.conn.sni
    except Exception:
        pass
    try:
        err = str(data.error)
    except Exception:
        pass
    _w({"phase": "tls_failed_client", "ts": time.strftime("%H:%M:%S"),
        "sni": sni, "error": err})
def client_connected(client):
    try:
        _w({"phase": "client_connected", "ts": time.strftime("%H:%M:%S"),
            "address": str(client.peername)})
    except Exception:
        pass

def client_connected(client):
    try:
        _w({"phase": "client_connected_pm", "ts": time.strftime("%H:%M:%S"),
            "proxy_mode": str(getattr(client, "proxy_mode", None)),
            "sockname": str(getattr(client, "sockname", None)),
            "peername": str(getattr(client, "peername", None))})
    except Exception:
        pass
