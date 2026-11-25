# Jersey Auto website

License shop + admin panel for the Jersey Auto desktop software.
FastAPI + PostgreSQL, pages are rendered on the server (no separate frontend to build).

* **Customers:** register, log in, see credits and licenses, buy a package with bKash or Nagad (number + TrxID), get the license key after the admin confirms.
* **Admin:** packages, users (add / edit / block / delete, **Login as user**), payment requests (approve / reject), licenses, settings, activity log.
* **Desktop app:** uses the JSON API under `/api/...` with the same email and password as the website.

## 1. Try it on your computer (2 minutes)

```bash
python -m venv venv
venv\Scripts\activate            # Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env           # Linux/Mac: cp .env.example .env
```
Edit `.env`: set `SECRET_KEY` (any long random text), `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `COOKIE_SECURE=false`, `TRUST_PROXY=false`, and remove the `DATABASE_URL` comment (a local SQLite file `jersey.db` is used). Then:

```bash
uvicorn app.main:app --reload
```
Open http://localhost:8000 and log in at `/login` with the admin from `.env`. First steps in the admin panel:
**Settings** -> enter your bKash / Nagad number and switch them on. **Packages** -> edit the three sample packages.

## 2. Put it online (Docker, HTTPS included)

You need a server (any VPS) with Docker and a domain whose DNS points to it.
```bash
cp .env.example .env     # set DOMAIN, POSTGRES_PASSWORD, SECRET_KEY, BASE_URL, ADMIN_*, SUPPORT_CONTACT, SMTP_* ; keep COOKIE_SECURE=true
docker compose up -d --build
```
Caddy gets the HTTPS certificate by itself. Back up the database every day:
`docker compose exec db pg_dump -U jersey jersey > backup-$(date +%F).sql`

Create more admins any time: `docker compose exec web python -m app.cli create-admin you@example.com --name "You"`

Move the old keys from the Node license server (`server/licenses.json`):
`docker compose cp licenses.json web:/tmp/l.json && docker compose exec web python -m app.cli import-legacy /tmp/l.json`
(Keys keep working; a key whose old `owner` e-mail has no account yet is claimed by the first account that activates it.)

## 3. Connect the desktop app

In the desktop project's `config.json`:
```json
{ "appName": "Jersey Auto", "licenseServer": "https://YOUR-DOMAIN", "websiteUrl": "https://YOUR-DOMAIN" }
```
The app opens `/register`, `/forgot` and `/dashboard/buy` of this site from its buttons.

## How a sale works

1. Customer picks a package -> sees your bKash/Nagad number and the exact amount -> pays -> enters their number and TrxID.
2. The request shows in **Admin > Payments** (and the Overview). You check the payment in your bKash/Nagad app and press **Approve** or **Reject** (with a reason the customer sees).
3. Approve creates exactly one license key with the package's credits and computer limit (double clicks and two admins at once are safe) and e-mails it. It also appears in the customer's dashboard and in the desktop app under "My licenses".
4. Package or price edits never change requests that were already made.

## API for the desktop app

All errors are `{"error": "message"}`. Tokens: `Authorization: Bearer <access_token>`.

| Call | Body | Reply |
|---|---|---|
| `POST /api/auth/login` | `{email, password, machine}` | `{access_token, refresh_token, user}` |
| `POST /api/auth/refresh` | `{refresh_token}` | `{access_token}` |
| `GET /api/me` | | `{user}` |
| `GET /api/my-licenses` | | `{licenses:[{key, credits, used, devices, activated_devices, disabled, note, created}]}` |
| `POST /api/activate` | `{key, machine}` | `{credits}` (binds this computer; a key with no owner is claimed by the caller) |
| `POST /api/status` | `{key, machine}` | `{credits, note}` |
| `POST /api/consume` | `{key, machine, count}` | `{credits}`, HTTP 402 when credits are not enough |
| `POST /api/refund` | `{key, machine, count}` | `{credits}` (never more than was consumed) |

## Security notes

* Passwords: argon2. Sessions: signed HttpOnly cookies. Forms: CSRF token. Login: max 5 tries per minute per address+email.
* Changing or resetting a password, or blocking a user, logs that user out everywhere (website and desktop app).
* **Login as user** is logged in the Activity page; it lasts 2 hours, cannot target administrators, and the admin powers are off while it is active.
* The rate limiter is in memory, so run one uvicorn worker (the Dockerfile does).
* Tables are created automatically at start (`create_all`). If you later change the database structure, add Alembic migrations first.

## Tests

`pip install -r requirements.txt && pytest` (21 tests: sign-up, payments, approval, licenses, admin, API). They use SQLite; to run them on PostgreSQL set `DATABASE_URL` first.
