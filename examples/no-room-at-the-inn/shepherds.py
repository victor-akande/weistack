#!/usr/bin/env python3
"""The shepherds, keeping watch by night: a small web server that the
topic good-news calls with each message.

    shepherds.py [-port 9000]

It needs WEISTACK, the cloud's address, and no keys. It believes every
message it gets, which is fine on your own machine. A real receiver checks
the message's signature first, as ../agents-on-the-record/alert.py does.
"""
import argparse
import http.server
import json
import os
import socketserver
import textwrap
import urllib.parse
import urllib.request


def confirm(link):
    """Accepts the subscription. Only the link's path and query are used:
    the address is ours, so a message cannot send us anywhere else."""
    u = urllib.parse.urlsplit(link)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{os.environ['WEISTACK']}{u.path}?{u.query}", timeout=10) as r:
        r.read()


class Shepherds(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        if message["type"] == "SubscriptionConfirmation":
            confirm(message["subscribe_url"])
            print("The shepherds are listening.", flush=True)
        elif message["type"] == "Notification":
            print(f"\n{message.get('subject') or 'A message'}:", flush=True)
            print(textwrap.fill(message["message"], 68, initial_indent="  ", subsequent_indent="  "), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # http.server looks this machine's name up in DNS here, which can
        # take many seconds on macOS. Nothing needs the name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-port", type=int, default=9000)
    port = p.parse_args().port
    try:
        server = Server(("127.0.0.1", port), Shepherds)
    except OSError as e:
        raise SystemExit(f"shepherds.py: port {port}: {e.strerror}") from e
    print("The shepherds keep watch by night.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nThe shepherds went home, glorifying and praising God.")


if __name__ == "__main__":
    main()
