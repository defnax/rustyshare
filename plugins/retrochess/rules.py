"""Chess rules for the rustyshare RetroChess plugin.

The board and the FEN follow RetroChess (gui/chess.cpp) exactly, because both sides
compare a hash of the FEN after every move:
- squares are numbered like RetroChess' tiles: row * 8 + col, row 0 = rank 8
- castling rights come from "king moved" / "rook moved" flags and the pieces on
  their squares (RetroChessWindow::updateCastlingRights / currentFen)
- the en passant field is set after every double pawn step
- the fullmove number goes up after Black's move (tile.cpp)
- hash = first 16 hex characters of SHA-256(FEN) (ChessDebugWidget::hashFen)
"""
import hashlib

WHITE, BLACK = 1, 0  # RetroChess piece colours
START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR"


def square_name(i):
    return "abcdefgh"[i % 8] + str(8 - i // 8)


def square_index(name):
    return (8 - int(name[1])) * 8 + "abcdefgh".index(name[0])


def color_of(p):
    return WHITE if p.isupper() else BLACK


class Position:
    def __init__(self):
        self.board = [None] * 64
        rows = START.split("/")
        for r, row in enumerate(rows):
            c = 0
            for ch in row:
                if ch.isdigit():
                    c += int(ch)
                else:
                    self.board[r * 8 + c] = ch
                    c += 1
        self.turn = WHITE
        self.king_moved = [False, False]
        self.rook_moved = [[False, False], [False, False]]  # [colour][0 = a-side, 1 = h-side]
        self.ep_pawn = -1  # tile of the pawn that just made a double step
        self.halfmove = 0
        self.fullmove = 1

    def copy(self):
        p = Position.__new__(Position)
        p.board = list(self.board)
        p.turn = self.turn
        p.king_moved = list(self.king_moved)
        p.rook_moved = [list(self.rook_moved[0]), list(self.rook_moved[1])]
        p.ep_pawn = self.ep_pawn
        p.halfmove = self.halfmove
        p.fullmove = self.fullmove
        return p

    # --- FEN and hash, exactly like RetroChessWindow::currentFen() ----------------
    def fen(self):
        rows = []
        for r in range(8):
            s, empty = "", 0
            for c in range(8):
                p = self.board[r * 8 + c]
                if not p:
                    empty += 1
                    continue
                if empty:
                    s += str(empty)
                    empty = 0
                s += p
            if empty:
                s += str(empty)
            rows.append(s)

        def has(r, c, piece):
            return self.board[r * 8 + c] == piece

        castling = ""
        if not self.king_moved[WHITE] and not self.rook_moved[WHITE][1] and has(7, 4, "K") and has(7, 7, "R"):
            castling += "K"
        if not self.king_moved[WHITE] and not self.rook_moved[WHITE][0] and has(7, 4, "K") and has(7, 0, "R"):
            castling += "Q"
        if not self.king_moved[BLACK] and not self.rook_moved[BLACK][1] and has(0, 4, "k") and has(0, 7, "r"):
            castling += "k"
        if not self.king_moved[BLACK] and not self.rook_moved[BLACK][0] and has(0, 4, "k") and has(0, 0, "r"):
            castling += "q"
        ep = "-"
        if self.ep_pawn >= 0 and self.board[self.ep_pawn] and self.board[self.ep_pawn].upper() == "P":
            pawn_white = self.board[self.ep_pawn].isupper()
            target_row = self.ep_pawn // 8 + (1 if pawn_white else -1)
            ep = "abcdefgh"[self.ep_pawn % 8] + str(8 - target_row)
        return "%s %s %s %s %d %d" % ("/".join(rows), "w" if self.turn == WHITE else "b",
                                      castling or "-", ep, self.halfmove, self.fullmove)

    def hash(self):
        return hashlib.sha256(self.fen().encode()).hexdigest()[:16]

    # --- attacks and moves ---------------------------------------------------------
    def attacked(self, sq, by):
        """is square sq attacked by colour `by`?"""
        r, c = divmod(sq, 8)
        # pawns: a white pawn attacks upwards (row - 1)
        pr = r + 1 if by == WHITE else r - 1
        pawn = "P" if by == WHITE else "p"
        for dc in (-1, 1):
            if 0 <= pr < 8 and 0 <= c + dc < 8 and self.board[pr * 8 + c + dc] == pawn:
                return True
        knight = "N" if by == WHITE else "n"
        for dr, dc in ((1, 2), (2, 1), (-1, 2), (-2, 1), (1, -2), (2, -1), (-1, -2), (-2, -1)):
            if 0 <= r + dr < 8 and 0 <= c + dc < 8 and self.board[(r + dr) * 8 + c + dc] == knight:
                return True
        king = "K" if by == WHITE else "k"
        for dr in (-1, 0, 1):
            for dc in (-1, 0, 1):
                if (dr or dc) and 0 <= r + dr < 8 and 0 <= c + dc < 8 and self.board[(r + dr) * 8 + c + dc] == king:
                    return True
        for dirs, pieces in ((((1, 0), (-1, 0), (0, 1), (0, -1)), "RQ"), (((1, 1), (1, -1), (-1, 1), (-1, -1)), "BQ")):
            for dr, dc in dirs:
                rr, cc = r + dr, c + dc
                while 0 <= rr < 8 and 0 <= cc < 8:
                    p = self.board[rr * 8 + cc]
                    if p:
                        if color_of(p) == by and p.upper() in pieces:
                            return True
                        break
                    rr += dr
                    cc += dc
        return False

    def king_square(self, colour):
        k = "K" if colour == WHITE else "k"
        return self.board.index(k) if k in self.board else -1

    def in_check(self, colour=None):
        colour = self.turn if colour is None else colour
        k = self.king_square(colour)
        return k >= 0 and self.attacked(k, 1 - colour)

    def can_castle(self, colour, king_side):
        row = 7 if colour == WHITE else 0
        side = 1 if king_side else 0
        rook_col = 7 if king_side else 0
        step = 1 if king_side else -1
        if self.king_moved[colour] or self.rook_moved[colour][side]:
            return False
        if self.board[row * 8 + 4] != ("K" if colour == WHITE else "k"):
            return False
        if self.board[row * 8 + rook_col] != ("R" if colour == WHITE else "r"):
            return False
        c = 4 + step
        while c != rook_col:
            if self.board[row * 8 + c]:
                return False
            c += step
        opp = 1 - colour
        return not (self.attacked(row * 8 + 4, opp) or self.attacked(row * 8 + 4 + step, opp)
                    or self.attacked(row * 8 + 4 + 2 * step, opp))

    def pseudo_moves(self, sq):
        p = self.board[sq]
        if not p or color_of(p) != self.turn:
            return []
        r, c = divmod(sq, 8)
        me = self.turn
        out = []

        def add(rr, cc):
            if 0 <= rr < 8 and 0 <= cc < 8:
                t = self.board[rr * 8 + cc]
                if not t or color_of(t) != me:
                    out.append(rr * 8 + cc)
                    return not t
            return False

        kind = p.upper()
        if kind == "P":
            d = -1 if me == WHITE else 1
            start = 6 if me == WHITE else 1
            if 0 <= r + d < 8 and not self.board[(r + d) * 8 + c]:
                out.append((r + d) * 8 + c)
                if r == start and not self.board[(r + 2 * d) * 8 + c]:
                    out.append((r + 2 * d) * 8 + c)
            for dc in (-1, 1):
                rr, cc = r + d, c + dc
                if 0 <= rr < 8 and 0 <= cc < 8:
                    t = self.board[rr * 8 + cc]
                    if t and color_of(t) != me:
                        out.append(rr * 8 + cc)
                    elif not t and self.ep_pawn == r * 8 + cc and self.board[self.ep_pawn] \
                            and self.board[self.ep_pawn].upper() == "P" and color_of(self.board[self.ep_pawn]) != me:
                        out.append(rr * 8 + cc)  # en passant
        elif kind == "N":
            for dr, dc in ((1, 2), (2, 1), (-1, 2), (-2, 1), (1, -2), (2, -1), (-1, -2), (-2, -1)):
                add(r + dr, c + dc)
        elif kind == "K":
            for dr in (-1, 0, 1):
                for dc in (-1, 0, 1):
                    if dr or dc:
                        add(r + dr, c + dc)
            row = 7 if me == WHITE else 0
            if sq == row * 8 + 4:
                if self.can_castle(me, True):
                    out.append(row * 8 + 6)
                if self.can_castle(me, False):
                    out.append(row * 8 + 2)
        else:
            dirs = []
            if kind in "RQ":
                dirs += [(1, 0), (-1, 0), (0, 1), (0, -1)]
            if kind in "BQ":
                dirs += [(1, 1), (1, -1), (-1, 1), (-1, -1)]
            for dr, dc in dirs:
                rr, cc = r + dr, c + dc
                while add(rr, cc):
                    rr += dr
                    cc += dc
        return out

    def legal_moves(self):
        """{from square: [to squares]} for the side to move"""
        res = {}
        for sq in range(64):
            p = self.board[sq]
            if not p or color_of(p) != self.turn:
                continue
            tos = []
            for to in self.pseudo_moves(sq):
                nxt = self.copy()
                nxt._apply(sq, to, "Q")
                if not nxt.in_check(self.turn):
                    tos.append(to)
            if tos:
                res[sq] = tos
        return res

    def is_legal(self, frm, to):
        return to in self.legal_moves().get(frm, [])

    def needs_promotion(self, frm, to):
        p = self.board[frm]
        return bool(p) and p.upper() == "P" and to // 8 in (0, 7)

    def _apply(self, frm, to, promotion):
        """moves without checking; returns (captured piece, notation)"""
        p = self.board[frm]
        me = color_of(p)
        kind = p.upper()
        captured = self.board[to]
        captured_tile = to
        fr, fc = divmod(frm, 8)
        tr, tc = divmod(to, 8)
        # en passant capture: pawn moves diagonally onto an empty square
        if kind == "P" and fc != tc and not captured:
            captured_tile = fr * 8 + tc
            captured = self.board[captured_tile]
            self.board[captured_tile] = None
        self.board[to] = p
        self.board[frm] = None
        if kind == "P" and tr in (0, 7):
            q = (promotion or "Q").upper()
            q = "N" if q == "H" else q
            if q not in "QRBN":
                q = "Q"
            self.board[to] = q if me == WHITE else q.lower()
        if kind == "K" and abs(tc - fc) == 2:  # castling: the rook too
            rook_from, rook_to = (tr * 8 + 7, tr * 8 + 5) if tc == 6 else (tr * 8, tr * 8 + 3)
            self.board[rook_to] = self.board[rook_from]
            self.board[rook_from] = None
        # updateCastlingRights()
        if kind == "K":
            self.king_moved[me] = True
        elif kind == "R":
            if fr == 0 and fc in (0, 7):
                self.rook_moved[BLACK][1 if fc == 7 else 0] = True
            elif fr == 7 and fc in (0, 7):
                self.rook_moved[WHITE][1 if fc == 7 else 0] = True
        if captured and captured.upper() == "R":
            ccol = color_of(captured)
            if tr == (7 if ccol == WHITE else 0) and tc in (0, 7) and captured_tile == to:
                self.rook_moved[ccol][1 if tc == 7 else 0] = True
        # updateEnPassantTarget(), updateHalfmoveClock()
        self.ep_pawn = to if kind == "P" and abs(tr - fr) == 2 else -1
        self.halfmove = 0 if kind == "P" or captured else self.halfmove + 1
        self.turn = 1 - self.turn
        if self.turn == WHITE:
            self.fullmove += 1
        return captured

    def play(self, frm, to, promotion="-"):
        """a legal move; returns its notation (like e2e4, e7e8q)"""
        if not self.is_legal(frm, to):
            raise ValueError("illegal move %s%s" % (square_name(frm), square_name(to)))
        uci = square_name(frm) + square_name(to)
        if self.needs_promotion(frm, to):
            q = promotion if promotion and promotion != "-" else "Q"
            uci += ("n" if q.upper() == "H" else q.lower())
        self._apply(frm, to, promotion if promotion != "-" else "Q")
        return uci

    def is_dead(self):
        """RetroChessWindow::isDeadPosition()"""
        bishops = knights = 0
        bishop_colour = -1
        for sq, p in enumerate(self.board):
            if not p or p.upper() == "K":
                continue
            if p.upper() == "B":
                bishops += 1
                c = (sq // 8 + sq % 8) % 2
                if bishop_colour < 0:
                    bishop_colour = c
                elif bishop_colour != c:
                    return False
            elif p.upper() == "N":
                knights += 1
            else:
                return False
        if bishops + knights <= 1:
            return True
        return knights == 0 and bishops > 0

    def key(self):
        """RetroChessWindow::currentPositionKey(), for repetitions"""
        k = "".join(p or "." for p in self.board)
        k += " w " if self.turn == WHITE else " b "
        k += "K" if not self.king_moved[WHITE] and not self.rook_moved[WHITE][1] else "-"
        k += "Q" if not self.king_moved[WHITE] and not self.rook_moved[WHITE][0] else "-"
        k += "k" if not self.king_moved[BLACK] and not self.rook_moved[BLACK][1] else "-"
        k += "q" if not self.king_moved[BLACK] and not self.rook_moved[BLACK][0] else "-"
        dest = -1
        if self.ep_pawn >= 0:
            r, c = divmod(self.ep_pawn, 8)
            to = (r + (-1 if self.turn == WHITE else 1)) * 8 + c
            moves = self.legal_moves()
            for dc in (-1, 1):
                if 0 <= c + dc < 8 and to in moves.get(r * 8 + c + dc, []) \
                        and (self.board[r * 8 + c + dc] or "").upper() == "P":
                    dest = to
                    break
        return k + " " + ("-" if dest < 0 else str(dest))

    def outcome(self, occurrences=0):
        """RetroChessWindow::resultJudge(): None while it goes on, else (result, reason).
        occurrences = how often the current position was seen"""
        if self.is_dead():
            return ("1/2-1/2", "Draw by dead position")
        if self.legal_moves():
            if occurrences >= 5:
                return ("1/2-1/2", "Draw by fivefold repetition")
            if self.halfmove >= 150:
                return ("1/2-1/2", "Draw by the 75-move rule")
            return None
        if not self.in_check():
            return ("1/2-1/2", "Draw by stalemate")
        return ("0-1" if self.turn == WHITE else "1-0", "Checkmate")
