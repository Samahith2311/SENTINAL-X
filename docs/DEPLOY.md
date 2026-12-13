# Deploying SENTINEL-X (Render + MongoDB Atlas)

One Docker web service serves everything from a single origin:

| Path | What |
|---|---|
| `/` | Defense Center |
| `/attack/` | REDLAB attack simulator |
| `/api/*` | Defense Center API (`/api/health` is the only path outside Basic auth) |
| `/lab/*` | Decoy lab endpoints REDLAB attacks |
| `/redlab/api/*` | REDLAB control plane |

## 1. MongoDB Atlas

1. Create a free cluster and a database user.
2. Network Access: allow `0.0.0.0/0`, because Render free services have no fixed outbound IPs.
3. Copy the `mongodb+srv://...` connection string. It goes in `MONGODB_URI` on Render only, never in the repo.

## 2. Render

New **Web Service**, connect the repo, **Language: Docker** (uses `Dockerfile` at the root), **Instance type: Free**.

- Health check path: `/api/health`
- Render sets `PORT`; the image listens on it (one uvicorn worker, `--no-proxy-headers`).

Set these in **Environment** (Render dashboard, not in git):

| Variable | Render value | Notes |
|---|---|---|
| `MONGODB_URI` | your Atlas `mongodb+srv://` URI | Secret. |
| `MONGODB_DATABASE` | `sentinel_x` | |
| `HTTPS` | `true` | Secure cookies, `https` origin check. Requires `SITE_USER`/`SITE_PASSWORD` or the app refuses to start. |
| `SITE_USER` | your choice | HTTP Basic auth over the whole site. A good login also sets an 8-hour signed `sx_site` cookie (HttpOnly, SameSite=Strict, Secure with `HTTPS=true`) that is accepted in place of Basic auth, because browsers drop cached Basic credentials after the `/lab/login` decoy's 401s. A restart invalidates the cookie, and the browser asks for Basic auth once. |
| `SITE_PASSWORD` | long random value | Secret. Both empty = Basic auth off (local only). Setting only one refuses to start. |
| `CLIENT_IP_HEADER` | `CF-Connecting-IP` | Real client IP from Render's edge. Empty = socket peer / `TRUSTED_PROXIES`. |
| `LAB_ALLOW_NON_PRIVATE_TARGETS` | `true` | Needed on Render: callers and the host are public, so the private-only run check would refuse every run. Basic auth limits who can run scenarios. |
| `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` | optional, 16+ chars | Secret. Only used by `app/bootstrap_admin.py` (see below). |

Optional, keep defaults unless needed: `TRUSTED_PROXIES` (ignored while `CLIENT_IP_HEADER` is set), `REDLAB_ALLOWED_ORIGINS`, `LAN_IP` (two-port local setup only), `LEGAL_OPERATOR_NAME`, `LEGAL_CONTACT_EMAIL`, `LEGAL_GOVERNING_LAW`, `SENTINEL_BOOTSTRAP_ADMIN_USERNAME`, and the tuning values in `backend/app/config.py` (`LAB_*`, `DET_*`, `BLOCK_TTL_SECONDS`, `AUTO_CONTAIN`, `SESSION_*`, `RETENTION_DAYS_*`, ...).

## 3. First administrator

Either:

- open `https://<service>.onrender.com/` (after the Basic auth prompt) and finish the first-run setup page while the database has no users, or
- run the bootstrap locally against Atlas:

  ```powershell
  $env:MONGODB_URI = "<atlas uri>"
  $env:SENTINEL_BOOTSTRAP_ADMIN_PASSWORD = "<16+ chars>"
  backend\venv\Scripts\python.exe backend\app\bootstrap_admin.py
  ```

## 4. Local Docker check

```powershell
docker build -t sentinel-x .
docker run --rm -p 8000:8000 `
  -e MONGODB_URI="mongodb://host.docker.internal:27017" `
  -e SITE_USER=demo -e SITE_PASSWORD="<local test password>" `
  sentinel-x
```

Then open `http://127.0.0.1:8000/` (Defense Center) and `http://127.0.0.1:8000/attack/` (REDLAB).

If the local `mongod` runs as a replica set (for example `rs0`), it advertises `localhost:27017`, which the container cannot reach, and `/api/health` reports `"mongo":"down"`. Add `directConnection=true`: `MONGODB_URI="mongodb://host.docker.internal:27017/?directConnection=true"`.

## Notes

- Free Render services sleep when idle; the first request after that takes a while.
- The local two-port setup (`scripts/start.ps1` / `start.sh`: API on 8000, REDLAB on 9000) is unchanged and does not need any of the variables above.
- To build the `/attack/` REDLAB bundle outside Docker: set `REDLAB_BASE_PATH=/attack/` and run `npm run build` in `redlab/` (output: `redlab/dist-attack/`).
