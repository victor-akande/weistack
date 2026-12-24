#!/usr/bin/env python3
"""The ticket shop's program: it stands in for the web servers.

    ./shop.py open      sell a ticket every second, and back the orders up
                        every 20 seconds, until Ctrl+C
    ./shop.py restore   put the newest backup's orders into the standby region
    ./shop.py return    copy the standby's orders back to the home region
    ./shop.py report    how long the shop was down, and which orders are missing

Customers go to the region that the file state/live-region names. Each order
is one small file in that region's bucket.

Every region is reached through its own endpoint only, as it would have to
be on Huawei Cloud: bucket ticketshop-REGION through obs.REGION.

It needs no package. It reads HW_ACCESS_KEY, HW_SECRET_KEY, HTTPS_PROXY and
WEISTACK_CA, which env.sh sets.
"""
import base64
import datetime
import email.utils
import hashlib
import hmac
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

HOME, STANDBY = "af-south-1", "ap-southeast-3"
SELL_EVERY, BACKUP_EVERY = 1, 20  # seconds
STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state")
LIVE = os.path.join(STATE, "live-region")
RECEIPTS = os.path.join(STATE, "receipts.jsonl")


class Refused(Exception):
    """The cloud did not do what was asked."""


# ---- OBS ----------------------------------------------------------------------

def obs(method, region, key="", query="", body=None):
    """Sends one signed request to the region's bucket, through that region's
    endpoint. Returns the headers and the body, or raises Refused."""
    bucket = f"ticketshop-{region}"
    kind = "application/json" if body is not None else ""
    date = email.utils.formatdate(usegmt=True)
    to_sign = f"{method}\n\n{kind}\n{date}\n/{bucket}/{key}"
    secret = os.environ["HW_SECRET_KEY"].encode()
    signature = base64.b64encode(hmac.new(secret, to_sign.encode(), hashlib.sha1).digest()).decode()
    headers = {"Date": date, "Authorization": f"OBS {os.environ['HW_ACCESS_KEY']}:{signature}"}
    if kind:
        headers["Content-Type"] = kind
    url = f"https://{bucket}.obs.{region}.myhuaweicloud.com/{key}" + (f"?{query}" if query else "")
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    tls = ssl.create_default_context(cafile=os.environ["WEISTACK_CA"])
    try:
        with urllib.request.urlopen(request, timeout=10, context=tls) as answer:
            return answer.headers, answer.read()
    except urllib.error.HTTPError as e:
        with e:
            code = ET.fromstring(e.read() or b"<Error/>").findtext("Code", "")
        raise Refused(f"{region} answered {e.code} {code}".rstrip()) from None
    except OSError as e:
        raise Refused(f"cannot reach {region}: {getattr(e, 'reason', e)}") from None


def names(region, prefix):
    """The names of the bucket's files that start with prefix, in order."""
    found, marker = [], ""
    while True:
        query = urllib.parse.urlencode({"prefix": prefix, "marker": marker})
        page = ET.fromstring(obs("GET", region, query=query)[1])
        keys = [e.text for e in page.iter() if e.tag.endswith("}Key")]
        found += keys
        if page.findtext("{*}IsTruncated") != "true":
            return found
        marker = keys[-1]


def copy_orders(orders, region):
    """Writes the orders the region does not have yet. Returns how many."""
    there = set(names(region, "orders/"))
    missing = {k: v for k, v in orders.items() if k not in there}
    for key, order in missing.items():
        obs("PUT", region, key, body=json.dumps(order).encode())
    return len(missing)


# ---- the shop -------------------------------------------------------------------

def now():
    return datetime.datetime.now(datetime.timezone.utc)


def live_region():
    with open(LIVE, encoding="utf-8") as f:
        return f.read().strip()


def receipts():
    """What every customer was told, kept outside the cloud."""
    if not os.path.exists(RECEIPTS):
        return []
    with open(RECEIPTS, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.endswith("\n")]


def say(text):
    print(f"{now():%H:%M:%S}  {text}", flush=True)


def sell():
    """One customer after the other, each sent to the live region."""
    number = len(receipts())
    while True:
        number += 1
        region = live_region()
        order = {"order": number, "tickets": 1 + number % 4, "time": now().isoformat()}
        try:
            obs("PUT", region, f"orders/{number:06}.json", body=json.dumps(order).encode())
            answer = "saved"
            say(f"order {number} saved in {region}")
        except Refused as e:
            answer = "refused"
            say(f"order {number} REFUSED: {e}")
        with open(RECEIPTS, "a", encoding="utf-8") as f:
            receipt = {"order": number, "time": now().isoformat(), "region": region, "answer": answer}
            f.write(json.dumps(receipt) + "\n")
        time.sleep(SELL_EVERY)


def back_up():
    """Copies the home region's orders to the standby region, as one file."""
    seen = {}
    while True:
        time.sleep(BACKUP_EVERY)
        if live_region() != HOME:
            say(f"backup  paused: customers are in {live_region()}")
            continue
        try:
            for key in names(HOME, "orders/"):
                if key not in seen:
                    seen[key] = json.loads(obs("GET", HOME, key)[1])
            key = f"backups/{now():%Y%m%dT%H%M%SZ}.json"
            headers, _ = obs("PUT", STANDBY, key, body=json.dumps(seen).encode())
            kms_key = headers["x-obs-server-side-encryption-kms-key-id"]
            say(f"backup  {len(seen)} orders copied to {STANDBY}, encrypted with key {kms_key}")
        except Refused as e:
            say(f"backup  FAILED: {e}")


def open_shop():
    threading.Thread(target=back_up, daemon=True).start()
    try:
        sell()
    except KeyboardInterrupt:
        print("the shop is closed")


# ---- the failover ------------------------------------------------------------------

def restore():
    backups = names(STANDBY, "backups/")
    if not backups:
        sys.exit(f"shop.py: there is no backup in {STANDBY}")
    orders = json.loads(obs("GET", STANDBY, backups[-1])[1])
    print(f"newest backup: {backups[-1]}, {len(orders)} orders")
    print(f"written to {STANDBY}: {copy_orders(orders, STANDBY)} orders")


def go_home():
    orders = {k: json.loads(obs("GET", STANDBY, k)[1]) for k in names(STANDBY, "orders/")}
    print(f"{STANDBY} has {len(orders)} orders")
    print(f"new for {HOME}, and copied: {copy_orders(orders, HOME)} orders")


def last_outage(told):
    """The last run of refused orders, and the first order saved after it."""
    refused, back = [], None
    for r in told:
        if r["answer"] == "refused":
            refused, back = ([], None) if back else (refused, None)
            refused.append(r)
        elif refused and not back:
            back = r
    return refused, back


def report():
    """Compares what customers were told with what the live region has."""
    told, region = receipts(), live_region()
    refused, back = last_outage(told)
    line("orders refused", len(refused))
    if back:
        down, up = (datetime.datetime.fromisoformat(r["time"]) for r in (refused[0], back))
        line("first order refused", f"{down:%H:%M:%S}")
        line("first order saved again", f"{up:%H:%M:%S}, in {back['region']}")
        line("recovery time", f"{(up - down).total_seconds():.0f} seconds")
    there = set(names(region, "orders/"))
    saved = [r["order"] for r in told if r["answer"] == "saved"]
    lost = [n for n in saved if f"orders/{n:06}.json" not in there]
    line("orders confirmed", len(saved))
    line(f"of these, in {region}", len(saved) - len(lost))
    line("orders lost", f"{len(lost)} (numbers {lost[0]} to {lost[-1]})" if lost else 0)


def line(name, value):
    print(f"{name:<32}{value}")


def main():
    commands = {"open": open_shop, "restore": restore, "return": go_home, "report": report}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    for name in ("HW_ACCESS_KEY", "HW_SECRET_KEY", "HTTPS_PROXY", "WEISTACK_CA"):
        if not os.environ.get(name):
            sys.exit(f"shop.py: {name} is not set: run . ./env.sh first (see README.md)")
    try:
        commands[sys.argv[1]]()
    except Refused as e:
        sys.exit(f"shop.py: {e}")


if __name__ == "__main__":
    main()
