"""Loopback-only HTTP server without access to source commands or credentials."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from monitoring.exporters.protocol import Contract, clock, read_json


def serve(directory, port=9910):
    contract = Contract(read_json(directory / "contract.json"))
    scope = read_json(directory / "scope.json", 4096)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(2)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            prefix, sep, group = self.path.rpartition("/")
            if (prefix, sep) != ("/metrics", "/") or group not in contract.sources:
                self.send_error(404)
                return
            try:
                snapshot = read_json(directory / "snapshot.json")
                body = contract.exposition(group, contract.validate(snapshot, clock(), scope))
            except (OSError, KeyError, TypeError, ValueError, OverflowError):
                self.send_error(503, "Monitoring snapshot unavailable")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", port), Handler) as http:
        http.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--port", type=int, default=9910)
    args = parser.parse_args()
    serve(args.directory, args.port)
