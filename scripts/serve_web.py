"""Serve the DT124 EML demonstration on the local computer."""

from __future__ import annotations

import argparse
import json
import math
import sys
import threading
import webbrowser
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
DATA = WEB / "data"
sys.path.insert(0, str(ROOT / "src"))

from dt124.dataset import DEFAULT_MAX_MESSAGE_BYTES
from dt124.features import (
    FEATURE_NAMES,
    LEGACY_FEATURE_NAMES,
    baseline_prediction,
    feature_vector,
    feature_vector_v1,
    parse_eml,
)
from dt124.model import LegacyLogisticRegression, LogisticRegression


SAMPLE_IDS = ("normal", "review", "duplicate")
MAX_DISPLAY_ITEMS = 100
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def _number(value: object) -> float:
    try:
        if type(value) in (int, float) and math.isfinite(value):
            return float(value)
    except OverflowError:
        pass
    raise ValueError("Model coefficients must be finite numbers.")


def _load_model(
    values: dict, names: tuple[str, ...], model: LegacyLogisticRegression | LogisticRegression,
) -> LegacyLogisticRegression | LogisticRegression:
    if values.get("feature_names") != list(names):
        raise ValueError("Model feature list does not match the current feature extractor.")
    for key in ("means", "scales", "weights"):
        vector = values.get(key)
        if not isinstance(vector, list) or len(vector) != len(names):
            raise ValueError(f"Invalid {key} in the demo model.")
        setattr(model, key, [_number(value) for value in vector])
    if any(scale <= 0 for scale in model.scales):
        raise ValueError("Model scaling factors must be positive.")
    model.intercept = _number(values.get("intercept"))
    return model


@dataclass(frozen=True)
class Demo:
    v1: LegacyLogisticRegression
    v2: LogisticRegression
    threshold: float
    overview: dict
    samples: dict[str, bytes]

    @classmethod
    def load(cls) -> Demo:
        artifact = json.loads((DATA / "models.json").read_text(encoding="utf-8"))
        if artifact.get("schema_version") != 1 or artifact.get("threshold") != 0.5:
            raise ValueError("Unsupported demo model format or classification threshold.")
        v1 = _load_model(artifact["models"]["v1"], LEGACY_FEATURE_NAMES, LegacyLogisticRegression())
        v2 = _load_model(artifact["models"]["v2"], FEATURE_NAMES, LogisticRegression())
        overview = json.loads((DATA / "overview.json").read_text(encoding="utf-8"))
        samples = {name: (DATA / "samples" / f"{name}.eml").read_bytes() for name in SAMPLE_IDS}
        return cls(v1, v2, float(artifact["threshold"]), overview, samples)

    def analyze(self, raw: bytes) -> dict:
        record = parse_eml(raw)
        if not record["headers"]["present"]:
            raise ValueError("Expected at least one recognizable EML header.")

        urls = record["urls"]
        attachments = record["attachment_metadata"]
        # Display a bounded set of details while scoring with all parsed fields.
        headers = {
            name: value[:MAX_DISPLAY_ITEMS] if isinstance(value, list) else value
            for name, value in record["headers"].items()
        }
        authentication = {
            name: value[:MAX_DISPLAY_ITEMS] if isinstance(value, list) else value
            for name, value in record["authentication"].items()
        }
        return {
            "content_sha256": record["content_sha256"],
            "threshold": self.threshold,
            "metadata": {
                "headers": headers,
                "authentication": authentication,
                "urls": urls[:MAX_DISPLAY_ITEMS],
                "url_count": len(urls),
                "attachments": attachments[:MAX_DISPLAY_ITEMS],
                "attachment_count": len(attachments),
            },
            "indicators": record["safe_indicators"],
            "scores": {
                "v1": self.v1.predict_proba([feature_vector_v1(record)])[0],
                "v2": self.v2.predict_proba([feature_vector(record)])[0],
            },
            "baseline": bool(baseline_prediction(record)),
        }


class LocalServer(ThreadingHTTPServer):
    def __init__(self, port: int, demo: Demo):
        self.demo = demo
        super().__init__(("127.0.0.1", port), LocalHandler)


class LocalHandler(BaseHTTPRequestHandler):
    server: LocalServer

    def setup(self) -> None:
        self.request.settimeout(10)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        # Do not record uploaded filenames, query strings or message data.
        return

    def _send(
        self, status: HTTPStatus, payload: bytes, media_type: str, filename: str | None = None,
    ) -> None:
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (ConnectionError, TimeoutError):
            return

    def _json(self, status: HTTPStatus, payload: dict) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, status: HTTPStatus, message: str) -> None:
        self._json(status, {"error": message})

    def _local_request(self) -> bool:
        port = self.server.server_port
        hosts = {f"localhost:{port}", f"127.0.0.1:{port}"}
        if port == 80:
            hosts.update(("localhost", "127.0.0.1"))
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if (
            self.headers.get_all("Host", []) != [host]
            or host not in hosts
            or (origin is not None and origin != f"http://{host}")
            or self.headers.get("Sec-Fetch-Site") == "cross-site"
        ):
            self._error(HTTPStatus.FORBIDDEN, "Chỉ nhận yêu cầu từ trang DT124 trên máy này.")
            return False
        return True

    def _path(self) -> str | None:
        # Reject absolute-form targets and keep a fixed set of origin-relative paths.
        if not self.path.startswith("/") or self.path.startswith("//"):
            return None
        return urlsplit(self.path).path

    def _analysis(self, raw: bytes) -> None:
        try:
            payload = self.server.demo.analyze(raw)
        except Exception:
            # Parser errors can contain mail contents. Return a fixed message instead.
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "Không đọc được tệp EML này. Hãy kiểm tra định dạng tệp.")
            return
        self._json(HTTPStatus.OK, payload)

    def do_GET(self) -> None:
        if not self._local_request():
            return
        path = self._path()
        if path in STATIC_FILES:
            name, media_type = STATIC_FILES[path]
            try:
                payload = (WEB / name).read_bytes()
            except FileNotFoundError:
                pass
            else:
                self._send(HTTPStatus.OK, payload, media_type)
                return
        if path == "/api/overview":
            self._json(HTTPStatus.OK, self.server.demo.overview)
            return
        if path == "/api/data/demo.zip":
            try:
                payload = (DATA / "demo-data.zip").read_bytes()
            except FileNotFoundError:
                pass
            else:
                self._send(HTTPStatus.OK, payload, "application/zip", "dt124-demo-data.zip")
                return
        for sample_id, raw in self.server.demo.samples.items():
            endpoint = f"/api/samples/{sample_id}"
            if path == endpoint:
                self._analysis(raw)
                return
            if path == f"{endpoint}/download":
                self._send(HTTPStatus.OK, raw, "application/octet-stream", f"dt124-{sample_id}.eml")
                return
        self._error(HTTPStatus.NOT_FOUND, "Không tìm thấy nội dung này.")

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if not self._local_request():
            return
        if self._path() != "/api/analyze":
            self._error(HTTPStatus.NOT_FOUND, "Không tìm thấy nội dung này.")
            return
        if self.headers.get("Content-Type") != "application/octet-stream":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Hãy gửi tệp EML bằng ô chọn tệp trên trang.")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or len(lengths[0]) > 20
            or not lengths[0].isascii()
            or not lengths[0].isdigit()
        ):
            self._error(HTTPStatus.BAD_REQUEST, "Kích thước tệp không hợp lệ.")
            return
        size = int(lengths[0])
        if not size:
            self._error(HTTPStatus.BAD_REQUEST, "Tệp EML đang trống.")
            return
        if size > DEFAULT_MAX_MESSAGE_BYTES:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Tệp vượt giới hạn 5 MiB.")
            return
        try:
            raw = self.rfile.read(size)
        except (ConnectionError, TimeoutError):
            self._error(HTTPStatus.REQUEST_TIMEOUT, "Quá thời gian chờ đọc tệp.")
            return
        if len(raw) != size:
            self._error(HTTPStatus.BAD_REQUEST, "Tệp gửi lên chưa đầy đủ.")
            return
        self._analysis(raw)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765).")
    parser.add_argument("--open", action="store_true", help="Open the demo in the default browser.")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535.")
    try:
        server = LocalServer(args.port, Demo.load())
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"DT124: {exc}\n")
    with server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"DT124: {url} (Ctrl+C to stop)", flush=True)
        if args.open:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
