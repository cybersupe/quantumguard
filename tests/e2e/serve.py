"""Serve dashboard/build the way Vercel does, with the headers and redirects of dashboard/vercel.mjs.
VITE_API_URL must be the same as for the build, so the Content Security Policy is the one a deployment would get."""
import http.server
import json
import os
import re
import subprocess
import sys

ROOT = sys.argv[1]
READ = "import('./vercel.mjs').then(m => console.log(JSON.stringify(m.config)))"
CONFIG = json.loads(subprocess.run(["node", "-e", READ], cwd=os.path.dirname(ROOT.rstrip("/")), capture_output=True, text=True, check=True).stdout)
REDIRECTS = {r["source"]: r["destination"] for r in CONFIG["redirects"]}


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        path = self.asked = self.path.split("?")[0]
        if path in REDIRECTS:
            self.send_response(308)
            self.send_header("Location", REDIRECTS[path])
            return self.end_headers()
        if path != "/" and not os.path.isfile(ROOT + path):
            self.path = path + ".html" if os.path.isfile(ROOT + path + ".html") else "/shell.html"
        super().do_GET()

    def end_headers(self):
        for rule in CONFIG["headers"]:
            if re.fullmatch(rule["source"], getattr(self, "asked", "/")):
                for h in rule["headers"]:
                    self.send_header(h["key"], h["value"])
        super().end_headers()

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2]) if len(sys.argv) > 2 else 3999), Handler).serve_forever()
