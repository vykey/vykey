# Browser extension

The vykey extension fills logins from the vykey desktop app into web pages,
in Chrome, Chromium, Edge, Brave, Vivaldi and Firefox. It keeps no vault and no
copy of the data: it asks the running app, for one site at a time, and only
while a vault is unlocked.

## Using it

1. In vykey: **Settings → Browser → Browser extension** on. This registers
   `vykey-proxy` (shipped next to `vykey`) with the browsers of this user.
2. Install the extension and click **Connect** on the page it opens (or in
   its toolbar popup). The page shows an 8-digit code, and vykey asks
   "Connect browser?" with a code: click **Connect** only if both are the
   same.
3. Focus a login field: the vykey icon appears in it. Click it and pick a
   login. `Ctrl+Shift+L` fills the best match without the menu. The toolbar
   popup lists the logins of the page too, and copies their 2FA codes.

Logins are offered when their site and the page are the same registrable
domain: a login for `github.com` is offered on `gist.github.com`, never on
`github.com.evil.io` or `evil-github.com`. A login saved for `https://` is
not offered on an `http://` page.

### Unlocking from the browser

While vykey is locked, the menu and the popup say which vault waits on its
unlock screen and offer, without switching to vykey:

- **Unlock with fingerprint**, when a finger can open that vault (Linux:
  fingerprint unlock on for it and its key still stored, see the user
  guide). It starts vykey's own fingerprint check, the one its unlock
  screen runs; touch the reader and the menu shows the logins.
- **The master password**, in the toolbar popup only, if **Settings →
  Browser → Unlock from the browser** is on (off by default). Never in the
  menu under a field: that menu sits inside a web page, which could cover it
  with a fake one. The password goes to vykey inside the encrypted channel
  and Argon2 runs in vykey; but it is typed in the browser and passes
  through its memory, outside the protections of `vykey-harden`. After 3
  wrong passwords each further try waits 2 s, 4 s, … up to 5 minutes.
- **Open vykey** brings the app to the front, as before.

Connected browsers are listed under **Settings → Browser**; **Disconnect**
forgets one (it has to be connected again). Turning the setting off
unregisters `vykey-proxy` and refuses every request.

Not supported: browsers installed as Flatpak or Snap (they cannot start
programs outside their sandbox), and Safari.

## How it works

```
web page ── content script ── extension background ──native messaging──▶ vykey-proxy ──local socket──▶ vykey
              (field icon)        (talks to vykey)        (stdio)        (relays frames)                (vault)
```

- **Content script** (`browser-extension/src/content.ts`): finds login
  fields, shows the icon in a closed shadow root, opens the menu. It never
  receives a login list, only the username and password the user picked,
  and fills them only if its frame still has the origin they were asked
  for.
- **Menu** (`menu.html`): an extension page in an iframe. The page around
  it can neither read it nor draw a fake one with real data.
- **Background** (`background.ts`, `bridge.ts`): the only part that talks
  to vykey. The site of a request always comes from the browser (the URL
  of the frame that asked, or of the tab), never from the page.
- **`vykey-proxy`** (`crates/vykey-proxy`): the native messaging host. The
  browser starts it; it relays frames between stdin/stdout and the app's
  socket without reading them.
- **The app** (`crates/vykey-desktop/src/browser.rs` on top of
  `crates/vykey-bridge`): listens on the socket while the setting is on,
  pairs browsers and answers from the open vault.

Socket: `$XDG_RUNTIME_DIR/vykey-bridge.sock` on Linux (else
`/tmp/vykey-<uid>/`, a directory only that user may enter), the per-user
`$TMPDIR` on macOS, the named pipe `\\.\pipe\vykey-bridge-<user>` on
Windows.

## Protocol

Frames are a 32-bit little-endian length and that many bytes of UTF-8
JSON, on both legs (it is the native messaging format; the proxy forwards
frames unchanged). At most 1 MiB. Types: `crates/vykey-bridge/src/protocol.rs`
and `browser-extension/src/protocol.ts`.

Clear-text messages (extension → app):

| message | answer |
|---|---|
| `{"type":"hello"}` | `{"type":"hello","protocol":1,"app_key":"<base64>"}` |
| `{"type":"pair","client_key":"<base64>","name":"Chrome"}` | `{"type":"paired","client_id":"<hex>"}` once the user accepts |
| `{"type":"enc","client_id":…,"nonce":…,"data":…}` | `{"type":"enc","nonce":…,"data":…}` |

Any of them may be answered with `{"type":"error","code":…}`:
`not_running` (from the proxy: no app), `disabled` (setting off),
`not_paired` (unknown client: pair again), `denied`, `busy` (another
pairing dialog is open), `bad_request`.

Inside `enc`, requests `{"id":n,"cmd":…}` and responses
`{"id":n,"ok":{…}}` or `{"id":n,"error":"locked"|"not_found"|"failed"}`:

| `cmd` | fields | `ok` |
|---|---|---|
| `status` | | `{"locked":false,"vault":"Personal"}` |
| `show` | | `{}` — the app comes to the front (to unlock it) |
| `logins` | `url` | `{"logins":[{"id","title","username","has_totp"}]}`, best match first, no passwords |
| `fill` | `entry`, `url` | `{"username","password"}` if the login matches `url` |
| `totp` | `entry`, `url` | `{"code","remaining"}` if the login matches `url` |
| `unlock_fingerprint` | | `{}` once vykey's fingerprint check runs; the vault opens when a finger matches (poll `status`) |
| `unlock_password` | `password` | `{}` once the vault is open |

While locked, `status` also carries
`"unlock":{"vault":"Personal","fingerprint":true,"password":false}`: the
vault on vykey's unlock screen and what may open it from the browser.
Unlock errors: `not_allowed` (setting off, no fingerprint, or no vault on the
unlock screen), `wrong_password`, `too_many_attempts`.

## Encryption and pairing

Both sides hold a static X25519 key pair. The extension's private key is
created non-extractable by WebCrypto and kept as a `CryptoKey` in
IndexedDB; the app's is in `<config dir>/vykey/browser.json` (mode 0600)
with the list of paired browsers. That file holds no vault data.

- Pairing code: the first 32 bits of `SHA-256(client_pub ‖ app_pub)`
  modulo 10⁸, shown as `1234 5678` on both sides. If they match, nothing
  sits between the extension and the app.
- Session key: `HKDF-SHA256(ikm = X25519, salt = client_pub ‖ app_pub,
  info = "vykey-bridge/1")`.
- Messages: AES-256-GCM, random 96-bit nonce, associated data
  `"vykey-bridge/1 to-app <client_id>"` or `"… to-client …"`, so a message
  cannot be reflected back or moved to another client.

What this protects against: another process of the user connecting to the
socket learns nothing and cannot ask for anything without the extension's
key; the proxy and the browser's native messaging see only ciphertext. What
it does not: malware running as the user can still read the browser
profile or the app's memory (see `crates/vykey-harden` for what the app does
about the latter), and a script injected into a site (XSS) can read what is
filled into that site's form, as with any password manager.

`interop_vector` in `crates/vykey-bridge/src/crypto.rs` and
`browser-extension/src/crypto.test.ts` check the same test vector, so the
Rust and WebCrypto sides provably derive the same keys.

## Development

```sh
cargo build -p vykey-desktop -p vykey-proxy   # both into target/debug/
cargo run -p vykey-desktop                    # turn the setting on: registers target/debug/vykey-proxy
cd browser-extension
pnpm install
pnpm run build            # → dist/chrome, dist/firefox (pnpm run build -- --watch to rebuild on change)
pnpm run check            # TypeScript
pnpm test                 # crypto test vector (Node 22+)
```

Load the unpacked extension: Chrome `chrome://extensions` → Developer mode →
**Load unpacked** → `browser-extension/dist/chrome`; Firefox
`about:debugging` → This Firefox → **Load Temporary Add-on** →
`dist/firefox/manifest.json`. In Firefox, also allow the extension on all
sites (Extensions → vykey → Permissions): Manifest V3 add-ons ask for site
access separately.

`vykey-proxy install` / `uninstall` register or remove the host by hand
(for a proxy built elsewhere).

The Chromium extension id is fixed by the public `key` in the generated
manifest (`build.mjs`): `balnjlpkceljlikpdhhchlpgengbfmel`, the id the host
allows (`CHROMIUM_EXTENSION_IDS` in `crates/vykey-bridge/src/lib.rs`). A
build published to the Chrome Web Store gets the store's id, which has to be
added to that list. The Firefox id is `browser@vykey`. The extension's
version follows the workspace version in `Cargo.toml`; the build fails if
`package.json` differs.
