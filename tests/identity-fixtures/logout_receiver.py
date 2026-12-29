"""Test-only in-memory receiver. Runs solely in a disposable Compose network."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

pending = {'/backchannel': [], '/admin-backchannel': []}


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Never log requests, tokens, or identities.

    def reply(self, status, body=b''):
        self.send_response(status)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        if self.path not in pending or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
            self.reply(400)
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 32768 or len(pending[self.path]) >= 8:
                self.reply(400)
                return
            fields = parse_qs(self.rfile.read(length).decode('ascii'), strict_parsing=True)
            tokens = fields.get('logout_token', [])
            if len(tokens) != 1 or not 0 < len(tokens[0]) <= 16384:
                self.reply(400)
                return
            pending[self.path].append(tokens[0].encode('ascii'))
            self.reply(200)
        except (ValueError, UnicodeError):
            self.reply(400)

    def do_GET(self):
        if self.path == '/ready':
            self.reply(200, b'ready')
        elif self.path == '/take' and pending['/backchannel']:
            self.reply(200, pending['/backchannel'].pop(0))
        elif self.path == '/admin-take' and pending['/admin-backchannel']:
            self.reply(200, pending['/admin-backchannel'].pop(0))
        else:
            self.reply(404)


if __name__ == '__main__':
    HTTPServer(('0.0.0.0', 8080), Receiver).serve_forever()
