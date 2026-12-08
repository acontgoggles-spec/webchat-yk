# Deploying WebChat-YK on Render — free, no card needed

## How files work now: device to device

When someone shares a file, the chat shows a **file card**. The file itself stays on the sender's
device. When another person taps **Download**, the two browsers connect directly (WebRTC) and the file
streams from the sender to the receiver, encrypted with the room key. Your Render server only passes a
few KB of connection set-up, so **files never touch Render's disk, memory or its 5 GB/month bandwidth.**

* Photos and videos up to 25 MB load straight into the chat when tapped (**Load**).
* Anything else is saved when tapped (**Download**). Files over 64 MB are written straight to disk in
  Chrome / Edge, so they can be any size. Firefox and Safari (including iPhone) hold the file in memory
  first, so there the limit is about 300 MB.
* Folders are zipped on the fly for each person who downloads them.
* Voice notes, text and calls work as before.

---

## 1. Put the project on GitHub

Unzip, open the folder in VS Code (the one that contains `package.json`), then in the terminal:

```bash
git init
git add .
git commit -m "WebChat-YK"
git branch -M main
git remote add origin https://github.com/<you>/webchat-yk.git
git push -u origin main
```

(`.gitignore` already keeps `node_modules/` and `uploads/` out.)
**Already deployed an earlier version?** Replace the files with the ones from this zip, then
`git add .`, `git commit -m "device to device"`, `git push` — Render redeploys by itself.

## 2. Create the Render web service

Render dashboard → **New → Web Service** → pick the repo, then:

| Setting | Value |
|---|---|
| Runtime | Node |
| Build command | `npm install --omit=dev` |
| Start command | `npm start` |
| Instance type | **Free** (no card is asked for) |
| Health check path | `/healthz` |
| Region | the one closest to your users |

Environment variables (Advanced): `NODE_VERSION` = `22`. That is all. Don't add `PORT`.

## 3. Keep it awake (free)

A free Render service sleeps after 15 minutes without traffic and needs about a minute to wake (a chat in
progress counts as traffic, quiet hours don't). Add a free monitor at
[uptimerobot.com](https://uptimerobot.com) (or cron-job.org): type **HTTP(s)**, URL
`https://YOUR-APP.onrender.com/healthz`, interval **5 minutes**.

## 4. Test it with two devices on DIFFERENT networks

Direct connections are the one thing that can't be fully tested without real devices, so do this once:

1. Open `https://YOUR-APP.onrender.com/healthz` → it says `ok`. In Render's **Logs** you should see
   `File sharing: device to device`.
2. On your laptop (Wi-Fi) create a room and copy the **invite link** (the link button next to the room code;
   it carries the encryption key).
3. Open the link on your phone using **mobile data** (not the same Wi-Fi).
4. Share a photo from the laptop; tap **Load** on the phone. Then share a PDF the other way round.
5. Try a 100–500 MB file from a laptop to a Chrome / Edge laptop.

If the phone says *"Couldn't connect to the sender…"* the two networks are blocking a direct connection
(see below).

---

## What to expect (the honest list)

* **The sender must stay online.** Their tab has to stay open (and, on a phone, the screen awake) until each
  person has finished. Nothing is stored anywhere, so there is no "download later". If the sender closes
  the page, their old file cards say so.
* **Late joiners miss older files** unless the sender is still online.
* **Some networks block direct connections** (strict campus or office Wi-Fi, a few mobile carriers). Those
  transfers fail with a clear message. A relay (TURN) server fixes it, but it needs a separate server and
  uses a lot of bandwidth; `docker-compose.yml` + `turnserver.conf` are included for a small VPS, and the
  server reads `TURN_URL` / `TURN_SECRET` if you set them. Most home and mobile networks work without it.
* **The sender uploads one copy per receiver**, so a popular file in a big room is slower for the sender.
* **People you connect to can see your IP address** (that's how direct connections work).
* **No resume:** a dropped transfer restarts from zero.
* **Rooms live in memory.** Any restart or redeploy empties all rooms; people see a notice and just
  create / join again.
* **Calls** use STUN only (same as before).

## Traffic guard (so the whole site can't be switched off)

Render's free workspace includes a small outbound allowance and, with no card on file, switches the service off
for the rest of the month when it is used up. The server counts everything it sends: at **75 %** of
today's budget voice notes pause; at **100 %** chat pauses until 00:00 UTC; a message tells everyone.
`DAILY_TRAFFIC_MB` (default 120, about 3.7 GB a month) sets the budget. Open
`https://YOUR-APP.onrender.com/api/traffic` to see today's use. On a paid plan set it to `0`.
The page itself is compressed (brotli / gzip), so a new visitor costs roughly 40 KB.

## Optional: server-side file storage with Cloudflare R2

Only if you later get a payment method (Cloudflare asks for one before it enables R2, though the free
allowance of 10 GB costs nothing). Then files can be stored for people who are offline:
create an R2 bucket and API token, add a CORS policy for your Render address (`GET`, `HEAD`, `PUT`), add
lifecycle rules (delete after 2 days, abort incomplete uploads after 1 day), and set
`R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET` in Render. With a bucket
configured the server switches to server mode on its own; `FILE_MODE=p2p` keeps device-to-device.

## Tuning (environment variables)

All optional — see `.env.example` for the full list.

| Variable | Default | Meaning |
|---|---|---|
| `FILE_MODE` | `p2p` (`server` if R2 is configured) | where files travel |
| `DAILY_TRAFFIC_MB` | 120 | what the server may send per day; `0` = off |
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
npm start          # http://localhost:3000
npm test           # unit tests: storage signing, uploader, device-to-device engine, traffic guard, compression
```

Open it in two browser windows (or two devices on your Wi-Fi) to try device-to-device sharing.

## What changed in this version

* **Device-to-device files and folders** (WebRTC), encrypted with the room key, with flow control,
  progress, cancel, disk streaming for huge files in Chrome / Edge, and clear error messages.
* **Traffic guard + compressed page** so Render's small free bandwidth can't take the site down.
* **Per-IP limits work behind Render** (they used the proxy's address, so everyone shared one limit).
* **Security fixes:** upload ids allowed path tricks (including deleting files outside the upload
  folder); uploaded files could be served as HTML; participant lists leaked each person's private
  `clientId` (which could be used to take over their seat); leaving a room kept delivering its messages.
* **Protection for a small server:** room / participant / message / voice-note limits, per-visitor rate
  limits, memory guard, crash guards, "server is restarting" notice, `/healthz` and `/api/traffic`.
* Optional R2 / local-disk storage is still there (`FILE_MODE=server`), with folder uploads now encrypted too.
