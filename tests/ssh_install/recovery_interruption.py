# SPDX-License-Identifier: AGPL-3.0-only
"""Pause the isolated Docker engine after it creates the first recovery volume."""

import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
from socketserver import ThreadingUnixStreamServer
from threading import Event, Thread
from urllib.parse import urlsplit


PLUGIN = "ponsonby-recovery-gate"
REQUEST_LIMIT = 256 * 1024


class VolumeCreationGate:
    def __init__(self):
        self.names = frozenset()
        self.reached = Event()
        self.release = Event()
        self.name = None

    def hold_successful_creation(self, request):
        fields = {key.casefold(): value for key, value in request.items()}
        if (fields.get("requestmethod") != "POST" or
                not urlsplit(fields.get("requesturi", "")).path.endswith("/volumes/create") or
                fields.get("responsestatuscode") != 201 or not self.names):
            return True
        # The JSON create receipt identifies the volume actually written by the daemon.
        volume = json.loads(base64.b64decode(fields["responsebody"], validate=True))
        if volume.get("Name") in self.names and not self.reached.is_set():
            self.name = volume["Name"]
            self.reached.set()
            return self.release.wait(timeout=60)
        return True


class PluginHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= REQUEST_LIMIT:
            self.send_error(413)
            return
        payload = self.rfile.read(length)
        if self.path == "/Plugin.Activate":
            response = {"Implements": ["authz"]}
        elif self.path in {"/AuthZPlugin.AuthZReq", "/AuthZPlugin.AuthZRes"}:
            allowed = True
            if self.path.endswith("AuthZRes"):
                allowed = self.server.gate.hold_successful_creation(json.loads(payload))
            response = {"Allow": allowed}
        else:
            self.send_error(404)
            return
        encoded = json.dumps(response).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.docker.plugins.v1.1+json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class PluginServer(ThreadingUnixStreamServer):
    daemon_threads = True

    # The nested client can disappear while the plugin is holding its response.
    def handle_error(self, _request, _client_address):
        pass


@contextmanager
def volume_creation_gate():
    directory = Path("/run/docker/plugins")
    directory.mkdir(mode=0o700, parents=True)
    path = directory / f"{PLUGIN}.sock"
    gate = VolumeCreationGate()
    with PluginServer(str(path), PluginHandler) as server:
        path.chmod(0o600)
        server.gate = gate
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield gate
        finally:
            gate.release.set()
            server.shutdown()
            worker.join(timeout=5)
    path.unlink()
