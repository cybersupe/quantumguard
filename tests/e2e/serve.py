"""Serve dashboard/build the way Vercel does: clean addresses, everything else gets the empty shell."""
import http.server
import os
import sys

ROOT = sys.argv[1]


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != "/" and not os.path.isfile(ROOT + path):
            self.path = path + ".html" if os.path.isfile(ROOT + path + ".html") else "/shell.html"
        super().do_GET()

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 3999), Handler).serve_forever()
