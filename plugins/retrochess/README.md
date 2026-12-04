# RetroChess for rustyshare

Plays chess with RetroShare's RetroChess plugin (and with other rustyshare nodes that
run this plugin). Like RetroChess, games run over GXS tunnels between identities,
service 0xc4e5, with the same JSON messages.

- Add a contact by identity id (or name, when rustyshare knows the identity). Its dot
  shows whether its RetroChess answers (green), plays (orange) or is offline.
- Invite it, with or without a clock; invitations from RetroChess players appear on
  the left. The one who accepts plays Black.
- Moves are checked on both sides: rules.py builds the same FEN as RetroChess and
  compares the position hash after every move.
- Draw offers, threefold / 50-move claims, resign, abort, timeout, rematch (colours
  change) and leaving work like in RetroChess.

Not done: watching games, the lobby (seeks) and the leaderboard. A RetroChess
player who wants to watch gets "not supported".

Needs Python 3 (`python` in plugin.json; on Windows maybe `py`). Contacts and the
chosen identity are kept in `retrochess.json` in this folder.
