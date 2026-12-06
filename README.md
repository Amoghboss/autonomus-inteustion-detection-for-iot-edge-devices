# SENTINEL: Database-backed sign-in

This project keeps the animation and layout from the supplied standalone `index.html`.
The form authenticates against FastAPI and a local SQLite database. It accepts
a username or email. Wrong usernames and wrong passwords get the same response:
**Invalid username or password.**

## Windows setup

Extract the ZIP and open PowerShell in its `SENTINEL\backend` folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m app.cli create-admin --username admin --email admin@example.com
.\.venv\Scripts\python.exe -m uvicorn app.main:get_app --factory --host 127.0.0.1 --port 8000
```

Enter a unique password when prompted. There is no default password. Open
**http://127.0.0.1:8000/** in your browser and sign in as `admin` with the
password you chose. Do not open the HTML by double-clicking; the server must be
running. On later runs, use only the last command. No npm installation is required.

If `py` is unavailable but Python is installed, use `python` for the first command.
If the port is occupied, stop your existing SENTINEL server before starting this
copy. Keep the server bound to `127.0.0.1` for the local demo.

## Accounts and storage

- The SQLite database is created automatically at `backend/data/sentinel.db`.
  Keep it private. It stores account records and Argon2id password hashes, not
  passwords. A database and accounts are not included in the download.
- To reset the local administrator password, run
  `.\.venv\Scripts\python.exe -m app.cli reset-password --username admin`.
  This invalidates that account's sessions. The webpage does not send reset emails.
- Sessions are server-side, with a hashed token in the database and an HttpOnly,
  SameSite=Strict cookie. Requests that change authentication state require CSRF
  protection, and failed attempts are rate-limited. No password is saved in
  browser storage. “Keep me signed in” persists the session, not credentials.
- The signed-in page is the Phase 1 account view, not a live intrusion dashboard.
  The server-protected endpoint `/api/me` rejects unsigned requests.

## Vercel hosting and account setup

Vercel uses the dedicated Turso database instead of the local SQLite file. When
running on Vercel, the app requires private `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`,
and `SENTINEL_SECRET_KEY` variables. Production requires HTTPS and uses Secure cookies.
Do not commit any of those values, an .env file, or a database export.

To create an administrator directly in the hosted database, from the repository
root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npx --yes vercel@latest link --scope amoghboss-projects --project autonomus-inteustion-detection-for-iot-edge-devices
npx --yes vercel@latest env run -e production -- .\.venv\Scripts\python.exe -m backend.app.cli create-admin --username amogh --email admin@example.com
```

Replace the example email. Choose your password at the hidden terminal prompt.
The CLI only needs database credentials; the sensitive signing key stays in
Vercel. Keep branch auto-deploy disabled until you intentionally change the
deployment workflow.
