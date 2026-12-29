# IP Awareness Lab
**Understand what websites can see.** A small Flask lab showing the address a web server observes for your connection.

## Features
Automatic IPv4/IPv6 detection, honest proxy reporting, verified ngrok mode, password-protected admin with counts only, no IP storage, no fingerprinting, no geolocation.

## Screenshots
_Placeholder: dashboard_ · _Placeholder: admin_

## Install on Termux (no root)
```bash
pkg update && pkg upgrade
pkg install python git
git clone https://github.com/MR-SHERA-H4CK3RS/Ip-Lab.git
cd Ip-Lab
pip install -r requirements.txt
python main.py
```
Open http://127.0.0.1:5000. Locally you will see a loopback address, which is correct.

## Linux
```bash
git clone https://github.com/MR-SHERA-H4CK3RS/Ip-Lab.git && cd Ip-Lab
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && python main.py
```

## ngrok hosting
Install the ngrok agent (Linux ARM64 build) from ngrok.com and add your token once: `ngrok config add-authtoken YOUR_TOKEN`.

Session 1:
```bash
TRUSTED_PROXY_COUNT=1 python main.py
```
Session 2:
```bash
ngrok http --inspect=false 5000
```
Open the `https://` URL ngrok prints.

On Termux, if ngrok fails with a DNS error, run `pkg install proot`, then `termux-chroot`, then ngrok inside that shell.

### How proxy trust is checked
Forwarded headers are used only if **all** of these hold: proxy mode is on; the direct peer is loopback; the last `X-Forwarded-For` entry is a valid IP; the forwarded protocol is HTTPS; and `Host` matches an HTTPS tunnel to this port reported by the local ngrok agent API. Otherwise the direct peer (usually 127.0.0.1) is shown, with the reason.

**Verify it yourself** with your real tunnel URL:
```bash
curl -H "X-Forwarded-For: 203.0.113.7" https://YOUR-URL.ngrok-free.app/api/detect
```
Pass: `proxy_verified` is true and `ip` is your own address, **not** 203.0.113.7.

## Configuration
| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 5000 | Listening port |
| `HOST` | 127.0.0.1 | Direct mode only. `0.0.0.0` for IPv4 LAN, `::` for IPv6 |
| `TRUSTED_PROXY_COUNT` | 0 | `1` for one local ngrok agent |
| `NGROK_API_URL` | http://127.0.0.1:4040/api/tunnels | Change if ngrok uses another port |
| `ADMIN_USERNAME` | admin | Admin name |
| `ADMIN_PASSWORD` | empty | 10+ characters to enable admin |
| `SECRET_KEY` | random per start | Session signing key |
| `COOKIE_SECURE` | follows proxy mode | Set `0` to log in over local HTTP in proxy mode |

## Admin setup
```bash
read -s -p "Admin password: " ADMIN_PASSWORD; export ADMIN_PASSWORD; echo
python main.py
```
Visit `/admin`. Metrics live in memory and reset on restart.

## API
`GET /api/detect` returns `status`, `ip`, `version`, `classification`, `is_public`, `protocol`, `timestamp`, `source`, `explanation`, `proxy_verified`. Errors: 429 (over 30/minute), 503 (address unavailable). No `ip` field is sent on errors.

`GET /admin/metrics` returns counts and timestamps; 401 without login.

## Privacy
The server must process your address to answer you. The app writes no addresses to disk or admin records. Rate limiting keeps keyed hashes of addresses in memory briefly. ngrok is a third party that sees visitor traffic and may log it. Tell people you share the link with.

## Troubleshooting
- **Shows 127.0.0.1 through ngrok:** read the explanation under the result; check `TRUSTED_PROXY_COUNT=1`, the agent's port 4040 and the tunnel port.
- **Port in use:** `PORT=8000 python main.py` and `ngrok http 8000`.
- **Admin login loops on local HTTP:** set `COOKIE_SECURE=0`.

## Limitations
A VPN, proxy or carrier NAT hides the original address. IPv6 appears only if your connection to the server or ngrok uses it. Other apps or processes on the same device are inside the trust boundary of local proxy mode. Rate limits and sessions assume a single process.

## License
MIT. See [LICENSE](LICENSE).
