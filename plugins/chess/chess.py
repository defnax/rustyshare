#!/usr/bin/env python3
"""Chess for rustyshare: plays chess with RetroShare's RetroChess plugin.

Like RetroChess (p3RetroChess.cc), games run over GXS tunnels between identities
(service 0xc4e5). Every message is one compact JSON object:
  chess_presence_request / chess_presence_reply   is the contact there?
  chess_invite, chess_accept, chess_reject, chess_cancel, chess_busy
  game_action {action}: "move:<seq>:<from>:<to>:<promo>:<hash>[:<whiteMs>:<blackMs>]",
      resign, draw_offer, draw_accept, draw_decline, timeout, abort,
      draw_repetition, draw_fifty_move, rematch_decline
  player_leave, rematch {color, game_id}
Squares are RetroChess tiles (row * 8 + col, row 0 = rank 8); the hash is checked
on both sides after every move (see rules.py).

rustyshare runs this program and talks to it with one JSON object per line
(see ../README.md); the page index.html talks to it with requests.
"""
import base64
import json
import os
import sys
import threading
import time
import uuid

from rules import BLACK, WHITE, Position, square_name

SERVICE = 0xC4E5
SETTINGS = "chess.json"
PROBE_EVERY = 90      # seconds between presence probes of a contact
PROBE_TIMEOUT = 45    # no reply: offline

lock = threading.RLock()
out_lock = threading.Lock()

own_ids = []          # [{id, name}]
settings = {"me": "", "contacts": []}  # contacts: [{id, name}]
tunnels = {}          # tunnel -> {"peer", "own", "up"}
peer_tunnel = {}      # peer -> tunnel
opening = {}          # ref -> peer (tunnelOpen sent, no answer yet)
queued = {}           # peer -> [message] waiting for the tunnel
presence = {}         # peer -> {"status", "nonce", "asked", "seen", ...}
invites_in = {}       # peer -> {"game_id", "tc", "own", "time"}
invites_out = {}      # peer -> {"game_id", "tc", "time"}
games = {}            # peer -> Game
notes = []            # short messages for the page


def write(msg):
    with out_lock:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()


def log(text, level="info"):
    write({"type": "log", "level": level, "msg": text})


last_badge = [-1]


def changed(peer=None):
    write({"type": "event", "data": {"kind": "update", "peer": peer}})
    # the number on the Chess tab in rustyshare's menu: what waits for us
    with lock:
        n = len(invites_in) + sum(1 for g in games.values() if g.my_turn() or (not g.finished and g.draw_from_peer)
                                  or (g.finished and g.rematch_from_peer is not None))
    if n != last_badge[0]:
        last_badge[0] = n
        write({"type": "badge", "count": n})


def note(text, peer=None, alert=False):
    """a line on the page; alert: also a popup in rustyshare's main window"""
    with lock:
        notes.append({"time": time.time(), "text": text, "peer": peer})
        del notes[:-20]
    if alert:
        write({"type": "notify", "title": "Chess", "text": text})
    changed(peer)


def now_ms():
    return int(time.time() * 1000)


def load_settings():
    try:
        with open(SETTINGS) as f:
            settings.update(json.load(f))
    except (OSError, ValueError):
        pass


def save_settings():
    try:
        with open(SETTINGS + ".tmp", "w") as f:
            json.dump(settings, f, indent=1)
        os.replace(SETTINGS + ".tmp", SETTINGS)
    except OSError as e:
        log("can't save settings: %s" % e, "warn")


def my_id():
    ids = [o["id"] for o in own_ids]
    if settings.get("me") in ids:
        return settings["me"]
    return ids[0] if ids else ""


def name_of(peer):
    for c in settings["contacts"]:
        if c["id"] == peer and c.get("name"):
            return c["name"]
    return peer[:8] + "…"


# --- tunnels ---------------------------------------------------------------------
def tunnel_send(tunnel, msg):
    data = json.dumps(msg, separators=(",", ":")).encode()
    write({"type": "tunnelSend", "tunnel": tunnel, "service": SERVICE, "data": base64.b64encode(data).decode()})


def send(peer, msg, own=None):
    """sends to a peer; opens a tunnel first when there is none (like
    p3RetroChess::requestGxsTunnel + the pending invites)"""
    with lock:
        t = peer_tunnel.get(peer)
        if t and tunnels.get(t, {}).get("up"):
            tunnel_send(t, msg)
            return
        queued.setdefault(peer, []).append(msg)
        del queued[peer][:-50]
        if t and t in tunnels:
            return  # opening, waits for "up"
        if peer in opening.values():
            return
        ref = uuid.uuid4().hex
        opening[ref] = peer
        req = {"type": "tunnelOpen", "to": peer, "service": SERVICE, "ref": ref}
        own = own or my_id()
        if own:
            req["own"] = own
        write(req)


def flush(peer):
    with lock:
        t = peer_tunnel.get(peer)
        if not t or not tunnels.get(t, {}).get("up"):
            return
        for msg in queued.pop(peer, []):
            tunnel_send(t, msg)


def on_tunnel_opened(msg):
    with lock:
        peer = opening.pop(msg.get("ref"), msg.get("to"))
        if msg.get("error"):
            dropped = queued.pop(peer, [])
            if peer in presence:
                presence[peer]["status"] = "offline"
            if any(m.get("type") == "chess_invite" for m in dropped):
                invites_out.pop(peer, None)
                note("Can't reach %s: %s" % (name_of(peer), msg["error"]), peer, True)
            changed(peer)
            return
        t = msg["tunnel"]
        tunnels.setdefault(t, {"peer": peer, "own": msg.get("own", ""), "up": False})
        peer_tunnel[peer] = t
    flush(peer)


def on_tunnel_status(msg):
    t, status = msg.get("tunnel"), msg.get("status")
    with lock:
        info = tunnels.get(t)
        if not info:
            info = tunnels[t] = {"peer": msg.get("from", ""), "own": msg.get("own", ""), "up": False}
        peer = info["peer"]
        if status == "up":
            info["up"] = True
            peer_tunnel[peer] = t
        elif status == "closed":
            tunnels.pop(t, None)
            if peer_tunnel.get(peer) == t:
                peer_tunnel.pop(peer)
        else:
            info["up"] = False
    if status == "up":
        flush(peer)
    changed(peer)


def on_tunnel_data(msg):
    t, peer, own = msg.get("tunnel"), msg.get("from", ""), msg.get("own", "")
    with lock:
        info = tunnels.setdefault(t, {"peer": peer, "own": own, "up": True})
        info["up"] = True
        peer_tunnel[peer] = t
    flush(peer)
    try:
        data = json.loads(base64.b64decode(msg.get("data", "")))
    except ValueError:
        return
    if isinstance(data, dict):
        with lock:
            handle_chess(peer, own, data)


# --- games -----------------------------------------------------------------------
def parse_tc(tc):
    """ChessTimeControl::fromNetString(): "5+3" -> (300000, 3000); None = unlimited"""
    try:
        m, i = str(tc).split("+")
        m, i = int(m), int(i)
        if 1 <= m <= 180 and 0 <= i <= 180:
            return m * 60000, i * 1000
    except ValueError:
        pass
    return None


class Game:
    def __init__(self, peer, own, side, game_id, tc):
        self.peer, self.own, self.game_id = peer, own, game_id
        self.side = side              # 0 = we play white, 1 = black (RetroChess player id)
        self.colour = WHITE if side == 0 else BLACK
        self.pos = Position()
        self.history = [self.pos.copy()]
        self.moves = []               # e2e4, e7e8q, ...
        self.last = None              # (from, to)
        self.counts = {self.pos.key(): 1}
        self.tc = tc if parse_tc(tc) else None
        limits = parse_tc(tc)
        self.clock = {WHITE: limits[0], BLACK: limits[0]} if limits else None
        self.increment = limits[1] if limits else 0
        self.running_since = now_ms()
        self.finished = False
        self.result = ""              # 1-0, 0-1, 1/2-1/2, *
        self.reason = ""
        self.paused = ""              # desynchronised
        self.draw_offered = False     # by us
        self.draw_from_peer = False
        self.rematch_sent = False
        self.rematch_from_peer = None  # their colour when they asked
        self.left = False

    def my_turn(self):
        return not self.finished and not self.paused and self.pos.turn == self.colour

    def clocks(self):
        if not self.clock:
            return None
        c = dict(self.clock)
        if not self.finished and not self.paused:
            c[self.pos.turn] -= now_ms() - self.running_since
        return {"white": max(0, c[WHITE]), "black": max(0, c[BLACK])}

    def switch_clock(self):
        """the side that moved used its time and gets the increment"""
        if not self.clock:
            return
        mover = 1 - self.pos.turn
        t = now_ms()
        self.clock[mover] -= t - self.running_since
        self.clock[mover] = max(1, self.clock[mover]) + self.increment
        self.running_since = t

    def stop_clock(self):
        if self.clock and not self.finished:
            self.clock[self.pos.turn] -= now_ms() - self.running_since
            self.running_since = now_ms()

    def finish(self, result, reason):
        self.stop_clock()
        self.finished = True
        self.result, self.reason = result, reason
        self.draw_offered = self.draw_from_peer = False

    def win(self, reason):
        self.finish("1-0" if self.colour == WHITE else "0-1", reason)

    def lose(self, reason):
        self.finish("0-1" if self.colour == WHITE else "1-0", reason)

    def after_move(self, frm, to, uci):
        self.moves.append(uci)
        self.last = (frm, to)
        self.history.append(self.pos.copy())
        k = self.pos.key()
        self.counts[k] = self.counts.get(k, 0) + 1
        self.draw_offered = self.draw_from_peer = False
        end = self.pos.outcome(self.counts[k])
        if end:
            self.finish(*end)

    def state(self):
        p = self.pos
        mine = self.my_turn()
        return {
            "peer": self.peer, "name": name_of(self.peer), "own": self.own, "gameId": self.game_id,
            "white": self.colour == WHITE, "board": p.board, "fen": p.fen(), "turn": "w" if p.turn == WHITE else "b",
            "myTurn": mine, "legal": {str(k): v for k, v in p.legal_moves().items()} if mine else {},
            "check": p.in_check(), "moves": self.moves, "last": self.last, "tc": self.tc,
            "clocks": self.clocks(), "finished": self.finished, "result": self.result, "reason": self.reason,
            "paused": self.paused, "drawOffered": self.draw_offered, "drawFromPeer": self.draw_from_peer,
            "rematchSent": self.rematch_sent, "rematchFromPeer": self.rematch_from_peer is not None,
            "left": self.left,
            "canClaimRepetition": mine and self.counts.get(p.key(), 0) >= 3,
            "canClaimFifty": mine and p.halfmove >= 100,
        }


def start_game(peer, own, side, game_id, tc, alert=False):
    games[peer] = Game(peer, own, side, game_id, tc)
    invites_in.pop(peer, None)
    invites_out.pop(peer, None)
    note("Game with %s started, you play %s" % (name_of(peer), "white" if side == 0 else "black"), peer, alert)


def action(peer, text):
    send(peer, {"type": "game_action", "action": text})


def play_move(g, frm, to, promo):
    """our move: apply, then send it like RetroChessWindow::sendMoveAction()"""
    if not g.my_turn():
        return "not your turn"
    if not g.pos.is_legal(frm, to):
        return "illegal move"
    promotion = "-"
    if g.pos.needs_promotion(frm, to):
        promotion = {"Q": "Q", "R": "R", "B": "B", "N": "H", "H": "H"}.get(str(promo or "Q").upper(), "Q")
    uci = g.pos.play(frm, to, promotion)
    g.switch_clock()
    seq = len(g.history)  # = m_boardHistory.size() - 1 after the move
    text = "move:%d:%d:%d:%s:%s" % (seq, frm, to, promotion, g.pos.hash())
    if g.clock:
        c = g.clock
        text += ":%d:%d" % (max(0, c[WHITE]), max(0, c[BLACK]))
    g.after_move(frm, to, uci)
    action(g.peer, text)
    return None


def remote_move(g, text):
    """applyGameAction("move:...") on the other side"""
    if g.finished or g.paused or g.pos.turn == g.colour:
        return
    parts = text.split(":")
    if len(parts) not in (6, 8):
        return desync(g, "Malformed move packet")
    try:
        seq, frm, to = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        return desync(g, "Malformed move packet")
    if seq < len(g.history):
        return  # already applied (resent)
    if seq != len(g.history):
        return desync(g, "Expected move sequence %d but received %d" % (len(g.history), seq))
    if not (0 <= frm < 64 and 0 <= to < 64) or not g.pos.is_legal(frm, to):
        return desync(g, "Received move %s%s is illegal here" % (square_name(frm) if 0 <= frm < 64 else "?",
                                                                square_name(to) if 0 <= to < 64 else "?"))
    promo = parts[4][:1] or "-"
    uci = g.pos.play(frm, to, promo if promo in "QRBH" else "Q")
    g.switch_clock()
    if g.pos.hash() != parts[5]:
        g.after_move(frm, to, uci)
        return desync(g, "Position hash differs after move %d" % seq)
    if len(parts) == 8 and g.clock:
        # only the opponent's clock is taken, clamped like RetroChess does
        try:
            reported = int(parts[6] if g.colour == BLACK else parts[7])
            theirs = 1 - g.colour
            upper = g.clock[theirs] + g.increment + 10000
            g.clock[theirs] = max(0, min(reported, upper))
        except ValueError:
            pass
    g.after_move(frm, to, uci)
    changed(g.peer)


def desync(g, reason):
    g.paused = reason
    g.stop_clock()
    log("desynchronised with %s: %s (FEN %s)" % (g.peer, reason, g.pos.fen()), "warn")
    changed(g.peer)


def game_action(peer, text):
    g = games.get(peer)
    if not g:
        return
    was_over = g.finished
    apply_game_action(g, peer, text)
    if g.finished and not was_over:
        outcome = "Draw" if g.result == "1/2-1/2" else "Game over" if g.result == "*" else \
            "You won" if (g.result == "1-0") == (g.colour == WHITE) else "You lost"
        note("%s against %s: %s" % (outcome, name_of(peer), g.reason), peer, True)
    elif text == "draw_offer" and g.draw_from_peer:
        note("%s offers a draw" % name_of(peer), peer, True)


def apply_game_action(g, peer, text):
    if text.startswith("move:"):
        return remote_move(g, text)
    if text.startswith("promotion:"):
        return  # the move carries the piece
    if text == "draw_repetition":
        if g.counts.get(g.pos.key(), 0) >= 3 and not g.finished:
            g.finish("1/2-1/2", "Draw by threefold repetition")
    elif text == "draw_fifty_move":
        if g.pos.halfmove >= 100 and not g.finished:
            g.finish("1/2-1/2", "Draw by the 50-move rule")
    elif text == "draw_offer":
        if not g.finished:
            g.draw_from_peer = True
    elif text == "draw_decline":
        g.draw_offered = False
        note("%s declined the draw" % name_of(peer), peer, True)
    elif text == "rematch_decline":
        g.rematch_sent = False
        note("%s declined the rematch" % name_of(peer), peer, True)
    elif g.finished:
        pass
    elif text == "abort":
        g.finish("*", "Opponent aborted the game")
    elif text == "resign":
        g.win("Opponent resigned")
    elif text == "draw_accept":
        if g.draw_offered:
            g.finish("1/2-1/2", "Draw agreed")
    elif text == "timeout":
        g.win("Opponent ran out of time")
    changed(peer)


def handle_chess(peer, own, m):
    t = m.get("type")
    if t == "chess_presence_request":
        if m.get("version") != 1 or not m.get("nonce"):
            return
        playing = [g for g in games.values() if not g.finished and g.own == own]
        reply = {"type": "chess_presence_reply", "version": 1, "nonce": m["nonce"],
                 "status": "playing" if playing else "available", "seeking": False}
        if playing:
            reply["opponent_id"] = playing[0].peer
            reply["game_id"] = playing[0].game_id
        send(peer, reply)
        # a contact that reaches us is there: probe back (like RetroChess)
        if any(c["id"] == peer for c in settings["contacts"]):
            probe(peer, force=True)
    elif t == "chess_presence_reply":
        p = presence.get(peer)
        if p and m.get("nonce") == p.get("nonce") and m.get("status") in ("available", "busy", "playing"):
            p.update(status=m["status"], seen=time.time(), nonce="", seeking=bool(m.get("seeking")))
            changed(peer)
    elif t == "chess_invite":
        g = games.get(peer)
        if g and not g.finished:
            return  # a game is running with this peer
        invites_in[peer] = {"game_id": m.get("game_id") or "", "tc": m.get("tc") if parse_tc(m.get("tc")) else None,
                            "own": own, "time": time.time()}
        note("%s invites you to a game%s" % (name_of(peer), (" (%s)" % m["tc"]) if parse_tc(m.get("tc")) else ""), peer, True)
    elif t == "chess_busy":
        if invites_out.pop(peer, None):
            note("%s is busy" % name_of(peer), peer, True)
    elif t == "chess_accept":
        inv = invites_out.get(peer)
        if not inv:
            return
        side = 1 if int(m.get("color", 1)) == 0 else 0  # they sent their own side
        tc = m.get("tc") if parse_tc(m.get("tc")) else inv.get("tc")
        start_game(peer, own, side, m.get("game_id") or inv["game_id"], tc, alert=True)
    elif t == "chess_cancel":
        if invites_in.pop(peer, None):
            note("%s withdrew the invitation" % name_of(peer), peer, True)
    elif t == "chess_reject":
        if invites_out.pop(peer, None):
            note("%s declined your invitation" % name_of(peer), peer, True)
    elif t == "player_leave":
        invites_in.pop(peer, None)
        g = games.get(peer)
        if g:
            g.left = True
            if not g.finished:
                g.finish("*", "Opponent left the game")
                note("%s left the game" % name_of(peer), peer, True)
            changed(peer)
    elif t == "rematch":
        g = games.get(peer)
        if not g:
            return action(peer, "rematch_decline")
        their_colour = int(m.get("color", 0))  # their old board colour: 0 black, 1 white
        incoming = m.get("game_id") or ""
        if g.rematch_sent:
            game_id = min(incoming, g.game_id) if incoming else g.game_id
            start_game(peer, g.own, 1 if their_colour == 0 else 0, game_id, g.tc, alert=True)
        else:
            g.rematch_from_peer = (their_colour, incoming)
            note("%s asks for a rematch" % name_of(peer), peer, True)
    elif t == "game_action":
        game_action(peer, str(m.get("action", "")))
    elif t == "chess_watch_req":
        send(peer, {"type": "chess_watch_end", "version": 1, "game_id": m.get("game_id", ""),
                    "reason": "Watching games is not supported by this client"})
    # chess_seek, leaderboard_* and the watch messages are not used here


# --- presence --------------------------------------------------------------------
def probe(peer, force=False):
    p = presence.setdefault(peer, {"status": "unknown", "nonce": "", "asked": 0, "seen": 0})
    if p["nonce"] and not force:
        return
    p["nonce"] = uuid.uuid4().hex
    p["asked"] = time.time()
    if p["status"] in ("unknown", "offline"):
        p["status"] = "checking"
    send(peer, {"type": "chess_presence_request", "version": 1, "nonce": p["nonce"]})


def ticker():
    while True:
        time.sleep(1)
        with lock:
            t = time.time()
            for c in settings["contacts"]:
                p = presence.get(c["id"])
                if not p or (not p["nonce"] and t - max(p["asked"], p["seen"]) > PROBE_EVERY):
                    probe(c["id"])
                elif p["nonce"] and t - p["asked"] > PROBE_TIMEOUT:
                    p["nonce"] = ""
                    if p["status"] != "offline":
                        p["status"] = "offline"
                        changed(c["id"])
            # onClockExpired(): only our own flag falls here; the other side says "timeout"
            for g in games.values():
                c = g.clocks()
                if c and g.my_turn() and c["white" if g.colour == WHITE else "black"] <= 0:
                    action(g.peer, "timeout")
                    g.lose("You ran out of time")
                    note("You lost against %s: you ran out of time" % name_of(g.peer), g.peer, True)
            for peer in [p for p, i in invites_out.items() if t - i["time"] > 600]:
                invites_out.pop(peer)
                changed(peer)


# --- the page --------------------------------------------------------------------
def contact_list():
    res = []
    for c in settings["contacts"]:
        p = presence.get(c["id"], {})
        g = games.get(c["id"])
        res.append({"id": c["id"], "name": c.get("name") or c["id"][:8], "status": p.get("status", "unknown"),
                    "invitedYou": c["id"] in invites_in, "invited": c["id"] in invites_out,
                    "game": bool(g and not g.finished)})
    return res


def status():
    return {
        "ownIds": own_ids, "me": my_id(), "contacts": contact_list(),
        "invitesIn": [{"peer": p, "name": name_of(p), "tc": i["tc"]} for p, i in invites_in.items()],
        "invitesOut": [{"peer": p, "name": name_of(p), "tc": i["tc"]} for p, i in invites_out.items()],
        "games": [{"peer": g.peer, "name": name_of(g.peer), "finished": g.finished, "result": g.result,
                   "myTurn": g.my_turn(), "white": g.colour == WHITE} for g in games.values()],
        "notes": notes[-8:],
    }


def request(method, params):
    peer = str(params.get("peer", "")).strip().lower()
    g = games.get(peer)
    if method == "status":
        return status()
    if method == "setMe":
        settings["me"] = params.get("id", "")
        save_settings()
        return {"ok": True}
    if method == "addContact":
        if len(peer) != 32 or any(ch not in "0123456789abcdef" for ch in peer):
            return {"error": "an identity id has 32 hex characters"}
        if any(o["id"] == peer for o in own_ids):
            return {"error": "that is one of your own identities"}
        settings["contacts"] = [c for c in settings["contacts"] if c["id"] != peer]
        settings["contacts"].append({"id": peer, "name": str(params.get("name", "")).strip()})
        save_settings()
        probe(peer, force=True)
        return {"ok": True}
    if method == "removeContact":
        settings["contacts"] = [c for c in settings["contacts"] if c["id"] != peer]
        presence.pop(peer, None)
        save_settings()
        return {"ok": True}
    if method == "probe":
        probe(peer, force=True)
        return {"ok": True}
    if method == "invite":
        if g and not g.finished:
            return {"error": "you already play with " + name_of(peer)}
        tc = params.get("tc") if parse_tc(params.get("tc")) else None
        game_id = str(uuid.uuid4())
        invites_out[peer] = {"game_id": game_id, "tc": tc, "time": time.time()}
        msg = {"type": "chess_invite", "game_id": game_id, "join_open_game": False}
        if tc:
            msg["tc"] = tc
        send(peer, msg)
        return {"ok": True}
    if method == "cancelInvite":
        if invites_out.pop(peer, None):
            send(peer, {"type": "chess_cancel"})
        return {"ok": True}
    if method == "acceptInvite":
        inv = invites_in.get(peer)
        if not inv:
            return {"error": "no invitation"}
        msg = {"type": "chess_accept", "game_id": inv["game_id"], "color": 1}
        if inv["tc"]:
            msg["tc"] = inv["tc"]
        send(peer, msg, inv["own"])
        start_game(peer, inv["own"] or my_id(), 1, inv["game_id"], inv["tc"])
        return {"ok": True}
    if method == "rejectInvite":
        if invites_in.pop(peer, None):
            send(peer, {"type": "chess_reject"})
        return {"ok": True}
    if method == "game":
        return g.state() if g else {"error": "no game"}
    if not g:
        return {"error": "no game with " + peer}
    if method == "move":
        err = play_move(g, int(params.get("from", -1)), int(params.get("to", -1)), params.get("promotion"))
        return {"error": err} if err else g.state()
    if method == "act":
        a = params.get("action")
        if a == "rematch":
            if not g.finished:
                return {"error": "the game is still running"}
            if g.rematch_from_peer is not None:
                return request("act", {"peer": peer, "action": "rematch_accept"})
            g.rematch_sent = True
            g.game_id = str(uuid.uuid4())
            send(peer, {"type": "rematch", "color": g.colour, "game_id": g.game_id})
        elif a == "rematch_accept" and g.rematch_from_peer is not None:
            their_colour, incoming = g.rematch_from_peer
            send(peer, {"type": "rematch", "color": g.colour, "game_id": incoming or g.game_id})
            start_game(peer, g.own, 1 if their_colour == 0 else 0, incoming or g.game_id, g.tc)
        elif a == "rematch_decline":
            g.rematch_from_peer = None
            action(peer, "rematch_decline")
        elif a == "close":
            if not g.finished or not g.left:
                send(peer, {"type": "player_leave"})
            games.pop(peer)
        elif g.finished:
            return {"error": "the game is over"}
        elif a == "resign":
            action(peer, "resign")
            g.lose("You resigned")
        elif a == "abort":
            action(peer, "abort")
            g.finish("*", "Game aborted")
        elif a == "draw_offer":
            g.draw_offered = True
            action(peer, "draw_offer")
        elif a in ("draw_accept", "draw_decline") and g.draw_from_peer:
            g.draw_from_peer = False
            action(peer, a)
            if a == "draw_accept":
                g.finish("1/2-1/2", "Draw agreed")
        elif a == "claim_repetition" and g.state()["canClaimRepetition"]:
            action(peer, "draw_repetition")
            g.finish("1/2-1/2", "Draw by threefold repetition")
        elif a == "claim_fifty" and g.state()["canClaimFifty"]:
            action(peer, "draw_fifty_move")
            g.finish("1/2-1/2", "Draw by the 50-move rule")
        else:
            return {"error": "not possible now"}
        changed(peer)
        return games[peer].state() if peer in games else {"ok": True}
    return {"error": "unknown method " + str(method)}


def handle(msg):
    t = msg.get("type")
    if t == "hello":
        with lock:
            own_ids[:] = msg.get("ownIds", [])
        log("Chess ready, %d own identities" % len(own_ids))
        changed()
    elif t == "tunnelOpened":
        on_tunnel_opened(msg)
    elif t == "tunnelStatus":
        on_tunnel_status(msg)
    elif t == "tunnelData":
        on_tunnel_data(msg)
    elif t == "request":
        with lock:
            try:
                result = request(msg.get("method"), msg.get("params") or {})
            except (ValueError, TypeError, KeyError) as e:
                result = {"error": str(e)}
        write({"type": "reply", "id": msg["id"], "result": result})
    elif t == "stop":
        with lock:
            for g in games.values():
                if not g.finished:
                    send(g.peer, {"type": "player_leave"})
        sys.exit(0)


load_settings()
threading.Thread(target=ticker, daemon=True).start()
for line in sys.stdin:  # ends when rustyshare stops
    line = line.strip()
    if line:
        try:
            handle(json.loads(line))
        except Exception as e:  # keep running
            log("error: %s" % e, "error")
