# pki-sign-bot

A small Telegram bot that signs PDFs with a private key that never leaves a
hardware token (PKCS#11 / SoftHSM). Send a PDF, reply with the token PIN, get
back a PAdES-B-B signature with an RFC 3161 timestamp and a visible stamp on
the last page.

```
send PDF  →  "reply with the PIN"  →  sign  →  signed PDF + audit line
```

Sending an already-signed PDF does not re-sign it — the bot returns a
verification report instead (chain, timestamp, integrity, signer).

## Why

Most "sign this PDF" scripts keep the key in a PEM file on disk. This one keeps
it in a PKCS#11 token, asks for the PIN per signature, deletes the PIN message
from the chat and closes the session immediately. The key object is never
exportable; the bot only ever sees the certificate.

## Security properties

* Private key stays in the token — no key file, nothing to back up or leak.
* PIN is requested for every signature, used once, never written anywhere.
* Single-user allowlist (`ALLOWED_USER_IDS`) — the bot ignores anyone else.
* Rate limit: 30 signatures/hour.
* One JSON audit line per signature (`audit.log`): chat id, input hash, output
  hash, timestamp.
* The visible stamp spells out what the signature is, so a reader without a
  verifier knows the file's integrity is covered.

## How the stamp is placed

Bottom of the last page, 252 × 40 pt box, 34 pt margin, four lines of 7 pt
Courier:

```
DIGITALLY SIGNED · <CN> · <RFC 3161 time>
PAdES-B-B signature with a DigiCert RFC 3161 timestamp,
key in a hardware token (FIPS 140-2 L1), covers the file.
CA: <issuer CN> - any change breaks the signature.
```

The corner is not fixed. The bot rasterises the last page at 36 dpi
(`pdftoppm -gray`) and scores a grid of candidate boxes — the whole lower third
bottom-up first, then the rest of the page — picking the first box with no ink,
or the emptiest one if every box is crowded. Rasterising instead of extracting
text is what also catches images, table rules, footers and other stamps.

The page is measured by its `CropBox` (what a viewer actually shows) and
`/Rotate` is applied to the raster, so the box is mapped back into PDF
coordinates before it becomes a field rectangle. On a rotated page the stamp
reads sideways with the rest of the page instead of landing somewhere random.

The chosen spot is logged and echoed in the Telegram caption (`bottom-left`,
`middle-right`, …).

Preview the stamp offline — no token, no PIN needed (uses a throwaway
self-signed cert):

```bash
python _stamp_preview.py in.pdf out.pdf
```

## Install

```bash
python -m venv ~/venvs/pyhanko
~/venvs/pyhanko/bin/pip install -r requirements.txt
apt install softhsm2 openssl poppler-utils
```

Create a token and generate a non-exportable key pair on it:

```bash
softhsm2-util --init-token --free --label my-signing-token --pin 1234 --so-pin 123456
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin 1234 --keypairgen --key-type rsa:2048 --label sig
```

Export the public key (public objects need no PIN) and issue a certificate for
it from your own CA — the cert is *not* imported onto the token:

```bash
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --read-object --type pubkey --label sig --output-file sigpub.der
openssl pkey -pubin -inform DER -in sigpub.der -out sigpub.pem

openssl req -new -newkey rsa:2048 -nodes -keyout dummy.key \
  -subj "/CN=Your Name/O=You/C=XX" -out req.csr

openssl x509 -req -in req.csr -force_pubkey sigpub.pem \
  -CA ca.crt -CAkey ca.key -CAcreateserial -days 1095 -sha256 -out signer.crt
```

The throwaway `dummy.key` only fills the CSR — `-force_pubkey` swaps in the
token's public key, so the certificate matches the key that will actually sign.
Verify with `openssl x509 -in signer.crt -noout -pubkey` against `sigpub.pem`.

## Configuration

Environment variables, or `bot.env` next to `bot.py` (`chmod 600`). See
`.env.example`. **Environment wins over the file** — that is how the same
`bot.py` runs under a container orchestrator (secrets injected by the panel)
and from a shell (file present).

| Key | Meaning |
|---|---|
| `BOT_TOKEN` | Telegram bot token from @BotFather |
| `ALLOWED_USER_IDS` | Comma-separated Telegram user ids allowed to sign |
| `PKCS11_LIB` | Path to `libsofthsm2.so` (or another PKCS#11 module) |
| `PKCS11_TOKEN` | Token label |
| `PKCS11_KEY_LABEL` | Key object label on the token |
| `PKCS11_CERT_LABEL` | Cert object label, used only when `SIGNER_CERT` is unset |
| `SIGNER_CERT` | Certificate file (PEM or DER) sent as the signer's cert |
| `CHAIN_PEM` | Intermediate/root chain appended to the signature |
| `TRUST_PEM` | Roots trusted when verifying an incoming signature |
| `TSA_URL` | RFC 3161 timestamp authority |

`SIGNER_CERT` takes precedence over the cert object inside the token, and
pyhanko's `PKCS11Signer(signing_cert=..., key_label=...)` looks up only the
private key by label. Changing the signing identity therefore means issuing a
new certificate and pointing `SIGNER_CERT` at it — the token is untouched.

Keep retired roots in `TRUST_PEM` as well, otherwise documents signed under an
older identity report "chain does not lead to your root".

## Run

```bash
python bot.py                                  # Telegram polling
python bot.py --selftest in.pdf out.pdf <PIN>  # sign without Telegram
```

### Container

The image carries `softhsm2`, `opensc`, `openssl` and `poppler-utils`; the token
directory is pinned by `/etc/softhsm2.conf` (`SOFTHSM2_CONF`), so nothing depends
on `$HOME`. Everything mutable lives under `/app/state`, which the image symlinks
to `incoming/`, `signed/`, `audit.log` and `offset.json` — one mount, no code
changes.

Three bind mounts are expected:

| host | container | contents |
|---|---|---|
| `/opt/pki-sign-bot/certs` | `/app/certs` (ro) | leaf, chain, trust roots |
| `/opt/pki-sign-bot/tokens` | `/var/lib/softhsm/tokens` | SoftHSM token store |
| `/opt/pki-sign-bot/state` | `/app/state` | incoming, signed, audit, offset |

```bash
docker build -t pki-sign-bot .
docker run -d --name pki-sign-bot --restart unless-stopped \
  --env-file bot.env \
  -v /opt/pki-sign-bot/certs:/app/certs:ro \
  -v /opt/pki-sign-bot/tokens:/var/lib/softhsm/tokens \
  -v /opt/pki-sign-bot/state:/app/state \
  pki-sign-bot
```

Deployed on Dokploy (`buildType: dockerfile`, custom git, build path `/`):
pushes to `main` are built by the panel. The panel supplies the environment
(`application.saveEnvironment`), the mounts above come from `mounts.create`.

Note the state directory must be owned by the container user (uid 10001), and
SoftHSM needs write access to its token store, not just read.

## Commands

`/help`, `/log` (last 10 signatures), `/cancel`, `/whoami`.

## Notes

* `incoming/` and `signed/` grow over time — prune them if it matters.
* Losing the token means issuing a new leaf from the same root; the root key is
  needed only for that.
* Rotating the bot token: `@BotFather → /revoke`, update `BOT_TOKEN`, restart.

## License

MIT — see `LICENSE`.
