import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

PORT = 9000
DIST_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "redlab", "dist"))


class SPARequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIST_DIR, **kwargs)

    def do_GET(self):
        # Serve file if exists, otherwise fallback to index.html for SPA routing
        path = self.translate_path(self.path)
        if not os.path.exists(path) or os.path.isdir(path):
            index_path = os.path.join(DIST_DIR, "index.html")
            if os.path.exists(index_path):
                self.path = "/index.html"
        return super().do_GET()

    def log_message(self, format, *args):
        # Compact logging
        sys.stderr.write(f"[REDLAB Server 9000] {args[0]} - {args[1]}\n")


def run():
    if not os.path.exists(DIST_DIR):
        print(f"[ERROR] REDLAB dist directory not found: {DIST_DIR}")
        print("Please build the REDLAB frontend first with 'npm run build' inside redlab/.")
        sys.exit(1)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), SPARequestHandler)
    print(f"REDLAB production server listening on http://0.0.0.0:{PORT} (serving {DIST_DIR})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping REDLAB server.")
        server.server_close()


if __name__ == "__main__":
    run()
