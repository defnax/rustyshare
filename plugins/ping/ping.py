#!/usr/bin/env python3
"""Example rustyshare plugin (see ../README.md): pings the friends that run it too.

rustyshare starts this program and talks to it with one JSON object per line on
stdin / stdout. Packets of service 0xc0de: sub type 1 = ping, 2 = pong; the payload
is the sender's time in milliseconds (8 bytes, big endian).
"""
import base64
import json
import struct
import sys
import threading
import time

SERVICE = 0xC0DE
PING, PONG = 1, 2

lock = threading.Lock()
online = {}   # ssl id -> name
results = {}  # ssl id -> {"rtt": ms, "time": unix seconds}


def write(msg):
    with lock:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()


def log(text, level="info"):
    write({"type": "log", "level": level, "msg": text})


def now_ms():
    return int(time.time() * 1000)


def send(peer, sub_type, payload):
    write({"type": "send", "peer": peer, "service": SERVICE, "subType": sub_type,
           "data": base64.b64encode(payload).decode()})


def ping(peer):
    send(peer, PING, struct.pack(">Q", now_ms()))


def status():
    return {"friends": [{"id": i, "name": n, **results.get(i, {})} for i, n in sorted(online.items(), key=lambda x: x[1])]}


def handle(msg):
    t = msg.get("type")
    if t == "hello":
        log("hello from rustyshare, I am " + msg.get("ownName", "?"))
    elif t == "peers":
        online.clear()
        online.update({p["id"]: p["name"] for p in msg.get("online", [])})
        write({"type": "event", "data": {"kind": "peers"}})
    elif t == "packet":
        data = base64.b64decode(msg.get("data", ""))
        if msg.get("subType") == PING:
            send(msg["peer"], PONG, data)  # answer with the same time
        elif msg.get("subType") == PONG and len(data) >= 8:
            rtt = now_ms() - struct.unpack(">Q", data[:8])[0]
            results[msg["peer"]] = {"rtt": rtt, "time": int(time.time())}
            write({"type": "event", "data": {"kind": "pong", "peer": msg["peer"], "rtt": rtt}})
    elif t == "request":
        method, params = msg.get("method"), msg.get("params") or {}
        if method == "status":
            result = status()
        elif method == "ping":
            for peer in ([params["peer"]] if params.get("peer") else list(online)):
                ping(peer)
            result = {"ok": True}
        else:
            result = {"error": "unknown method " + str(method)}
        write({"type": "reply", "id": msg["id"], "result": result})
    elif t == "stop":
        sys.exit(0)


def pinger():
    while True:
        time.sleep(30)
        for peer in list(online):
            ping(peer)


threading.Thread(target=pinger, daemon=True).start()
for line in sys.stdin:  # ends when rustyshare stops
    line = line.strip()
    if line:
        try:
            handle(json.loads(line))
        except Exception as e:  # keep running
            log("error: %s" % e, "error")
