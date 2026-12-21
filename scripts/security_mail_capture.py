"""Disposable loopback SMTP sink; never logs message bodies, addresses or codes."""
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import queue
import re
import socketserver
import threading


@contextmanager
def mail_capture(bind='127.0.0.1', smtp_port=0, http_port=0):
    messages = queue.Queue(maxsize=32)
    refused = threading.Event()

    class Smtp(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(10)
            def reply(value):
                self.wfile.write(value + b'\r\n')
                self.wfile.flush()
            reply(b'220 fixture ESMTP')
            sender = recipient = None
            while True:
                line = self.rfile.readline(65537)
                if not line or len(line) > 65536:
                    return
                command = line.strip()
                upper = command.upper()
                if upper.startswith((b'EHLO ', b'HELO ')):
                    reply(b'250 fixture')
                elif upper.startswith(b'MAIL FROM:'):
                    sender = command[10:].split(b' ', 1)[0].strip(b'<>').decode('ascii')
                    recipient = None
                    reply(b'250 ok')
                elif upper.startswith(b'RCPT TO:') and sender is not None and recipient is None:
                    recipient = command[8:].split(b' ', 1)[0].strip(b'<>').decode('ascii')
                    reply(b'250 ok')
                elif upper == b'DATA' and sender is not None and recipient is not None:
                    reply(b'354 end with dot')
                    body = bytearray()
                    while True:
                        row = self.rfile.readline(65537)
                        if not row or len(body) + len(row) > 65536:
                            return
                        if row in (b'.\r\n', b'.\n'):
                            break
                        body.extend(row[1:] if row.startswith(b'..') else row)
                    if refused.is_set():
                        reply(b'451 temporary fixture refusal')
                    else:
                        try:
                            message = BytesParser(policy=policy.default).parsebytes(bytes(body))
                            plain = message.get_body(preferencelist=('plain',))
                            text = plain.get_content() if plain else ''
                            messages.put_nowait((recipient, str(message['Subject']), text))
                        except (queue.Full, ValueError):
                            reply(b'451 fixture cannot accept')
                            continue
                        reply(b'250 accepted')
                    sender = recipient = None
                elif upper == b'RSET':
                    sender = recipient = None
                    reply(b'250 reset')
                elif upper == b'QUIT':
                    reply(b'221 bye')
                    return
                else:
                    reply(b'500 unsupported')

    # Only the disposable recipient-side probe can read the captured code.
    class Recipient(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == '/provider-recovery':
                try:
                    recipient, subject, body = messages.get(timeout=5)
                except queue.Empty:
                    self.send_error(404)
                    return
                import json
                value = json.dumps({'recipient': recipient, 'subject': subject, 'body': body}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(value)))
                self.end_headers()
                self.wfile.write(value)
                return
            if self.path != '/handoff':
                self.send_error(404)
                return
            try:
                recipient, subject, body = messages.get(timeout=5)
            except queue.Empty:
                self.send_error(404)
                return
            match = re.search(r'Verification code: ([0-9A-F]{64})', body)
            if recipient != 'recipient@example.invalid' or subject != 'SHIFT enrollment verification' or not match:
                self.send_error(409)
                return
            value = match[1].encode('ascii')
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(value)))
            self.end_headers()
            self.wfile.write(value)

    smtp = socketserver.ThreadingTCPServer((bind, smtp_port), Smtp)
    smtp.daemon_threads = True
    http = ThreadingHTTPServer((bind, http_port), Recipient)
    for service in (smtp, http):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    try:
        yield smtp.server_address[1], http.server_address[1], messages, refused
    finally:
        for service in (smtp, http):
            service.shutdown()
            service.server_close()


if __name__ == '__main__':
    # Only the disposable container invokes this; host publishes HTTP to loopback.
    import time
    with mail_capture('0.0.0.0', 2525, 8080):
        while True:
            time.sleep(60)
