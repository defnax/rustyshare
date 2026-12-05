# rustyshare plugins

A plugin is a separate program that rustyshare starts. It can be written in any
language: rustyshare talks to it with one JSON object per line on its standard
input and output.

RetroShare's plugins are C++ libraries for libretroshare and Qt, so rustyshare can't
load them. A rustyshare plugin can speak the same protocol (same service id and
items), so it works together with the RetroShare plugin of a friend.

## Folder

Each plugin is a folder here (or in the folder `RUSTYSHARE_PLUGINS` names) with a
`plugin.json`:

```json
{
  "name": "ping",
  "description": "what it does",
  "version": "1.0",
  "author": "you",
  "command": ["python", "ping.py"],
  "services": [ { "id": "0xc0de", "name": "rustyshare ping", "major": 1, "minor": 0 } ],
  "page": "index.html"
}
```

- `command`: the program and its arguments, started in the plugin's folder
  (on Windows maybe `["py", "ping.py"]`, or an `.exe`).
- `services`: the service ids the plugin handles. They are announced to friends like
  rustyshare's own services (with the versions given), and packets of these services
  go to the plugin. Ids of built-in services can't be used; at most 16 in total.
- `page`: optional web page (a file of the folder) shown as a tab in rustyshare.
- `tunnelServices`: optional GXS tunnel service ids (like `["0xc4e5"]`), see below.

Enable a plugin in Settings › Plugins; it starts at the next start of rustyshare.
If it ends, rustyshare starts it again after a pause.

## Messages

rustyshare → plugin:

| type | fields |
|---|---|
| `hello` | `api` (1), `ownId`, `ownName`, `ownIds`: `[{id, name}]` (own identities), `services`, `tunnelServices` |
| `peers` | `online`: `[{id, name}]`, sent when it changes |
| `packet` | `peer`, `service`, `subType`, `data` (base64, the item without the 8-byte header) |
| `request` | `id`, `method`, `params`: a call from the plugin's page, answer with `reply` |

plugin → rustyshare:

| type | fields |
|---|---|
| `send` | `peer`, `service`, `subType`, `data` (base64): a packet to a friend |
| `reply` | `id`, `result`: the answer to a `request` |
| `event` | `data`: something new for the page |
| `log` | `level` (`info`, `warn`, `error`, `debug`), `msg` |
| `notify` | `text`, `title` (optional): a popup in rustyshare's main window (not while the plugin's tab is open); a click opens the tab |
| `badge` | `count`: the number on the plugin's tab in the menu (0 hides it) |

Lines that are not JSON go to the plugin's log, like its standard error.

## GXS tunnels

Many RetroShare plugins (RetroChess, games, …) talk between *identities*, not
friends: through a GXS tunnel, an encrypted connection that friends of friends
carry (RsGxsTunnelService). A plugin gets these with `tunnelServices` in its
`plugin.json`. Tunnels are shared by services: one tunnel per pair of identities,
like in RetroShare.

plugin → rustyshare:

| type | fields |
|---|---|
| `tunnelOpen` | `to` (identity), `own` (optional, one of `ownIds`), `service`, `ref` (anything, comes back) |
| `tunnelSend` | `tunnel`, `service`, `data` (base64) |
| `tunnelClose` | `tunnel`, `service`: the tunnel closes when no service uses it any more |

rustyshare → plugin:

| type | fields |
|---|---|
| `tunnelOpened` | `ref`, `to`, `service`, then `tunnel` and `own`, or `error` |
| `tunnelStatus` | `tunnel`, `service`, `status` (`up`, `down`, `closed`), `from` (the other identity), `own` |
| `tunnelData` | `tunnel`, `service`, `from`, `own`, `data` (base64) |

`tunnelSend` data is sent again until the other side confirms it, also when the
tunnel is not up yet; still, it is best to wait for `up`. A tunnel that somebody
else opens to one of our identities shows up with its first `tunnelData`.

## Page

The page is served at `/rustyshare/pluginPage/<name>/<file>` and shown in a frame.
It talks to its plugin with:

- `POST /rustyshare/plugins/<name>/call` `{method, params}` → `{retval, result}`
- `POST /rustyshare/plugins/<name>/events` `{after}` → `{last, events, running}`
  (poll it, pass `last` as the next `after`)

and can use rustyshare's whole web API (`/rsPeers/…`, `/rsIdentity/…`, …).

Examples, in Python without extra modules:

- `ping/`: packets between friends.
- `chess/`: chess with RetroShare's RetroChess plugin, over GXS tunnels.
