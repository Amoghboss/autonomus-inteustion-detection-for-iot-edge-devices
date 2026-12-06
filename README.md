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

## Hosting

This package is tested locally and was not deployed. This local SQLite file is
not suitable for persistent accounts on Vercel's ephemeral function filesystem.
A Vercel version needs a durable database, HTTPS, production cookies, and a
server-side secret. Do not upload the SQLite file, passwords, or `.env` to GitHub.
The earlier Chrome warning must be dealt with separately through the site owner's review process.
