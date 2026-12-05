# Deploying WebChat-YK on Render (free) + Cloudflare R2 for files

Render runs the chat. **Cloudflare R2 stores the files**, and browsers upload to / download from R2
directly — so big files never touch Render's small disk, RAM, CPU or bandwidth quota.
Everything works without R2 too (files then use Render's temporary disk, capped at 100 MB each).

---

## 1. Put the project on GitHub

```bash
git init
git add .
git commit -m "WebChat-YK"
git branch -M main
git remote add origin https://github.com/<you>/webchat-yk.git
git push -u origin main
```

`.gitignore` already keeps `node_modules/` and `uploads/` out.

## 2. Create the R2 bucket (about 5 minutes)

1. Cloudflare dashboard → **R2 Object Storage** → **Create bucket** (e.g. `webchat-files`).
2. Bucket → **Settings → CORS policy** → paste this (use your real Render address; add
   `http://localhost:3000` too if you test locally):

   ```json
   [
     {
       "AllowedOrigins": ["https://YOUR-APP.onrender.com"],
       "AllowedMethods": ["GET", "HEAD", "PUT"],
       "AllowedHeaders": ["*"],
       "MaxAgeSeconds": 3600
     }
   ]
   ```

3. Bucket → **Settings → Object lifecycle rules**: delete objects after **2 days**, and abort
   incomplete multipart uploads after **1 day**. (The app already deletes files after 24 h while it
   is running; this is the safety net for files orphaned by a restart.)
4. R2 overview → **Manage API tokens → Create API token** → permission **Object Read & Write**,
   limited to this bucket. Copy the **Access Key ID** and **Secret Access Key**, and note your
   **Account ID** (shown on the R2 overview page).

## 3. Create the Render web service

Render dashboard → **New → Web Service** → pick the repo, then:

| Setting | Value |
|---|---|
| Runtime | Node |
| Build command | `npm install --omit=dev` |
| Start command | `npm start` |
| Instance type | Free |
| Health check path | `/healthz` |
| Region | the one closest to your users |

Environment variables (Environment tab):

| Name | Value |
|---|---|
| `NODE_VERSION` | `22` |
| `R2_ACCOUNT_ID` | your Cloudflare account id |
| `R2_ACCESS_KEY_ID` | from the API token |
| `R2_SECRET_ACCESS_KEY` | from the API token |
| `R2_BUCKET` | `webchat-files` (your bucket name) |

(Prefer a Blueprint? **New → Blueprint** with this repo uses `render.yaml` and asks for the four R2 values.)

When the service is live, go back to the bucket's CORS policy and make sure the origin is exactly
your Render URL (`https://<service>.onrender.com`, or your custom domain).

## 4. Keep it awake (free)

A free Render service sleeps after 15 minutes without traffic and takes about a minute to wake up
(a chat in progress counts as traffic, quiet hours don't). Add a free monitor at
[uptimerobot.com](https://uptimerobot.com) (or cron-job.org):

* type **HTTP(s)**, URL `https://YOUR-APP.onrender.com/healthz`, interval **5 minutes**.

One always-on free service fits inside Render's 750 free instance hours per month; a second free
service in the same workspace would not. For a service that is truly always on, upgrade the
instance to **Starter** (paid) — nothing else changes.

## 5. Check that it works

1. `https://YOUR-APP.onrender.com/healthz` shows `ok`.
2. Render → **Logs** shows a line like `File storage: bucket "webchat-files" … max 1.00 GB per file`.
   (If it says `local disk`, one of the four `R2_*` variables is missing.)
3. Create a room, send a 50–100 MB file, open the room on a second device and download it.
   The file should appear in the R2 bucket, and the upload bar should move smoothly.
4. If a file upload fails with *"File storage refused the upload"*, the bucket's CORS policy does
   not match your site address — fix the `AllowedOrigins` entry.

---

## What to expect on the free plan

* **Rooms live in memory.** Any restart, redeploy or Render maintenance restart empties all rooms and
  message history; people see a notice and just create / join again. (Keeping history across
  restarts would need a database — not included.)
* **Files are temporary:** deleted `FILE_TTL_HOURS` (24 h) after they were sent, to stay inside R2's
  free 10 GB.
* **Render's free bandwidth is small** (Render lists 5 GB/month for the free workspace). With R2 only chat
  text and the page itself pass through Render, and the page is re-validated (tiny 304 replies)
  instead of re-downloaded on every visit.
* **A public, anonymous file drop attracts abuse.** The built-in limits help (rooms per IP, uploads
  per minute, size cap, auto-delete). If you see misuse, lower `MAX_FILE_MB`, `ROOMS_PER_IP_PER_HOUR`
  or `FILE_TTL_HOURS`.
* **Voice / video calls** use STUN only. A TURN relay (`docker-compose.yml` + `turnserver.conf`) needs
  open UDP ports, which a Render web service doesn't provide — run it on a small VPS or use a hosted
  TURN service and set `TURN_URL` / `TURN_SECRET`. Most networks work without it.
* **Nothing free lasts forever.** Keep the repo on GitHub; the included `Dockerfile` runs the same app on
  any other host if Render's free terms ever change.

## Tuning (environment variables)

All optional — see `.env.example` for the complete list with defaults.

| Variable | Default | Meaning |
|---|---|---|
| `MAX_FILE_MB` | 1024 | largest file when using R2 |
| `MAX_LOCAL_FILE_MB` | 100 | largest file when using local disk (also used if R2 is down) |
| `FILE_TTL_HOURS` | 24 | how long files are kept |
| `MAX_ROOMS` | 2000 | rooms alive at once |
| `ROOMS_PER_IP_PER_HOUR` | 20 | rooms one visitor can create per hour |
| `MAX_PARTICIPANTS` | 50 | people per room |
| `MAX_SOCKETS_PER_IP` | 30 | devices / tabs per visitor IP |
| `MAX_VOICE_KB` | 3072 | size of one voice note |
| `MEMORY_LIMIT_MB` | 400 | above this RAM use, new rooms and voice notes are refused |
| `TRUST_PROXY` | 1 | set `0` if you run it somewhere **without** a proxy in front |

## Run it on your own computer

```bash
npm install
npm start          # http://localhost:3000   (files go to ./uploads unless R2_* variables are set)
npm test           # unit tests: storage request signing + the browser uploader
```

## What changed in this version

* **Direct-to-R2 uploads and downloads** (multipart, 8 MiB parts, retries, progress, cancel). Still
  end-to-end encrypted: the browser encrypts each 1 MiB block before it leaves the device.
* **Folder uploads are now encrypted** too (they used to be stored unencrypted on the server).
* **Per-IP limits work behind Render:** they used the proxy's address, so every visitor shared one limit.
* **Security fixes:** upload ids could be used for path tricks (including deleting files outside the
  upload folder); uploaded files could be served as HTML; per-chunk and per-file size caps were missing.
* **Leaving a room now really leaves it** (the old code kept delivering that room's messages).
* **Protection for a small server:** room / participant / message / voice-note / upload limits,
  per-visitor rate limits, memory guard, stale-upload cleanup, files auto-expire, crash guards.
* `/healthz` for health checks and pingers, a "server is restarting" notice before deploys, the page
  is cached smartly, and a Dockerfile + `render.yaml` are included.
