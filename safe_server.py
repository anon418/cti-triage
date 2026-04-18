from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote
import os

BLOCKED_NAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
}

class SafeHandler(SimpleHTTPRequestHandler):
    def _is_blocked(self, url_path: str) -> bool:
        path = unquote(url_path.split("?", 1)[0].split("#", 1)[0])
        parts = [p for p in Path(path).parts if p not in ("\\", "/")]

        for part in parts:
            if part in BLOCKED_NAMES:
                return True

        return False

    def do_GET(self):
        if self._is_blocked(self.path):
            self.send_error(403, "Forbidden")
            return
        super().do_GET()

    def do_HEAD(self):
        if self._is_blocked(self.path):
            self.send_error(403, "Forbidden")
            return
        super().do_HEAD()

if __name__ == "__main__":
    host = "0.0.0.0"
    port = 8000
    os.chdir(r"C:\Users\roasm\project\cti-triage")
    server = ThreadingHTTPServer((host, port), SafeHandler)
    print(f"Serving on http://{host}:{port}")
    server.serve_forever()