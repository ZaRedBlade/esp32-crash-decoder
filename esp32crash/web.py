"""A local web page for pasting a log into.

Standard library only: ``http.server`` serves one static page and two small
JSON endpoints. The page has no external assets, so it works with the network
unplugged, and the server binds to localhost by default - the log never leaves
the machine.
"""

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List
from urllib.parse import unquote

from . import __version__
from .engine import analyze_text

#: 8 MB of log is far more than a serial capture should ever be
MAX_BODY = 8 * 1024 * 1024

WEB_DIR = Path(__file__).resolve().parent / "web"
SAMPLE_DIR = Path(__file__).resolve().parent / "samples"


def list_samples() -> List[str]:
    """Names of the bundled sample logs (empty when installed without them)."""
    if not SAMPLE_DIR.is_dir():
        return []
    return sorted(path.name for path in SAMPLE_DIR.glob("*.log"))


def load_sample(name: str) -> str:
    if name not in list_samples():
        raise KeyError(name)
    return (SAMPLE_DIR / name).read_text(encoding="utf-8", errors="replace")


class Handler(BaseHTTPRequestHandler):
    server_version = "esp32-crash-decoder/" + __version__

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass  # keep the terminal clean; the page shows errors itself

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            index = WEB_DIR / "index.html"
            if not index.is_file():
                self._json(500, {"error": "index.html is missing from the install"})
                return
            self._send(200, index.read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/api/samples":
            self._json(200, {"samples": list_samples()})
            return
        if path.startswith("/api/samples/"):
            name = unquote(path[len("/api/samples/"):])
            try:
                text = load_sample(name)
            except KeyError:
                self._json(404, {"error": "unknown sample"})
                return
            self._json(200, {"name": name, "text": text})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        path = self.path.split("?", 1)[0]
        if path != "/api/diagnose":
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._json(400, {"error": "bad Content-Length"})
            return
        if length <= 0:
            self._json(400, {"error": "empty request body"})
            return
        if length > MAX_BODY:
            self._json(413, {"error": "log is larger than 8 MB"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._json(400, {"error": "body must be JSON"})
            return
        text = payload.get("log")
        if not isinstance(text, str):
            self._json(400, {"error": "body must be {\"log\": \"...\"}"})
            return
        source = payload.get("source")
        if not isinstance(source, str) or not source:
            source = "<pasted log>"
        try:
            report = analyze_text(text, source=source)
        except Exception as error:  # keep the server alive on a bad log
            self._json(500, {"error": "could not analyse this log: %s" % error})
            return
        self._json(200, report.to_dict())


def serve(host: str = "127.0.0.1", port: int = 8321, open_browser: bool = False) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    url = "http://%s:%d/" % (host, port)
    print("ESP32 Crash Decoder %s" % __version__)
    print("Open %s and paste a serial log. Ctrl+C stops the server." % url)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
