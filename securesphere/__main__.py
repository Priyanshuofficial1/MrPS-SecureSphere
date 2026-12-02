"""Local health/API shell for SecureSphere; auth primitives are in core.py."""
import argparse, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from .core import connect

class Handler(BaseHTTPRequestHandler):
    db_path = "securesphere.db"
    def do_GET(self):
        if self.path == "/health":
            body = {"status":"ok","product":"MrPS SecureSphere","database":"sqlite"}
            self.send_response(200)
        else:
            body = {"error":"not_found"}
            self.send_response(404)
        self.send_header("Content-Type","application/json")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())
    def log_message(self, fmt, *args):
        return

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',default='securesphere.db'); p.add_argument('--host',default='127.0.0.1'); p.add_argument('--port',type=int,default=8787); a=p.parse_args()
    connect(a.db).close(); Handler.db_path=a.db
    print(f'MrPS SecureSphere listening on http://{a.host}:{a.port} (local development only)')
    HTTPServer((a.host,a.port),Handler).serve_forever()
if __name__ == '__main__': main()
