# Secure Student Result System

Information Security semester project: a Python socket server, a client (console or
window) and a SQLite database, protected with hashing, MFA, RBAC, AES and RSA. All people and marks
in it are invented.

## Install and run

Needs Python 3.12 or newer. In PowerShell, inside this folder:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python init_system.py
```

Then double-click **Start Demo.bat** (or run `python gui.py`). It opens three windows: the
server, which explains every request, the phone with the one-time codes, and the client. The
attacks are buttons in the client window. If `.venv` or `data/` is missing, they are created.

### Without the windows

`init_system.py` creates `data/` with the keys, the database and the demo users. The demo
usernames and passwords are in `DEMO_USERS` in that file. Then use three consoles:

```powershell
.venv\Scripts\python server.py        # 1: the server, TLS on port 5443
.venv\Scripts\python otp_viewer.py    # 2: the simulated phone for one-time codes
.venv\Scripts\python client.py        # 3: the client
```

On Linux use `.venv/bin/python` instead.

To see every control working in one go, with PASS or FAIL for each:

```powershell
.venv\Scripts\python demo.py --pause
```

To run the tests: `.venv\Scripts\python -m unittest discover -s tests`

The live presentation, divided between the four group members, is in
[DEMO_GUIDE.md](DEMO_GUIDE.md).

## Files

| File | Purpose |
| --- | --- |
| `server.py` | Socket server; login, OTP and role checks on every request |
| `gui.py`, `Start Demo.bat` | Server, phone and client windows for the demonstration |
| `client.py` | Console client with a menu for each role |
| `database.py` | SQLite access; every query is parameterised |
| `security.py` | Password hashing, OTP, AES, RSA signing and key wrapping, TLS |
| `init_system.py` | First-time setup: keys, database, demo data |
| `otp_viewer.py` | Simulated delivery of one-time codes |
| `verify_sheet.py` | Checks a signed result sheet offline with the public key |
| `sql_injection_lab.py` | `v1_vulnerable_*` and `v2_secure_*` login and search |
| `demo.py`, `tests/` | Demonstration of every topic; automated tests |

## How each topic is applied

| Topic | Where | What it does |
| --- | --- | --- |
| Hashing | `security.hash_password` | bcrypt, cost 12, a new salt for each password |
| Integrity | `KeyRing.row_hash` | Hash on each result row, checked on every read |
| MFA | `Service.check_otp` | 6 random digits, stored hashed, 3 minutes, locked after 3 wrong tries |
| RBAC | `PERMISSIONS`, `_own_course`, `_own_or_admin_student` | Role check, then ownership check |
| AES | `KeyRing.encrypt` | AES-256-GCM for marks, ID numbers, the change log and stored sheets |
| RSA | `KeyRing.sign_sheet`, `generate_keys` | RSA-PSS signatures; RSA-OAEP wraps the AES key |
| SQL injection | `sql_injection_lab.py` | `' OR '1'='1` works on v1 and fails on v2 |
| TLS | `server_tls_context` | TLS 1.2 or newer; the client accepts only the server's own certificate |
| Audit log | `audit_log` table | User, action, target, time; only the admin can read it |

### Choices that go beyond the proposal

- **The row hash is keyed (HMAC-SHA-256).** With plain SHA-256, someone who edits a mark
  in the database can also recalculate its hash. Without the server's key they cannot.
- **OTP hashes are keyed too.** There are only a million possible codes, so a plain hash
  could be reversed by trying them all.
- **Wrong OTP tries count per account.** Logging in again does not give three new tries.
  Five wrong passwords also lock an account. Locks last 5 minutes, or until the admin unlocks.
- **Signed results are final.** Marks cannot change until the admin reopens them, with a reason.
- **Marks have three parts:** assignment (20), midterm (30) and final (50). The grade scale
  is `GRADES` in `server.py`; adjust it to your university's rules.

## Keys

`data/` holds the private keys, so it is limited to your OS account (administrators can
still open it) and ignored by Git. To encrypt the private key files as well, set the
`SRS_KEY_PASSPHRASE` environment variable before `init_system.py` and before every server
start. If you lose `data/keys`, the marks cannot be recovered.

To serve other machines, run `init_system.py --server-name <server IP>` and
`server.py --host <server IP>`. Those clients need only `tls_cert.pem` and, to verify sheets,
`signing_public.pem`. Never copy the other key files.

## Limitations

- OTPs are shown through a file (`data/otp_outbox.txt`), not sent by SMS or e-mail.
- Keys are files on the server, not in a hardware module. Someone who takes over the
  server's OS account can read them.
- The TLS certificate is self-signed. The client trusts exactly that certificate.
- The row hash detects changed rows. It does not detect a deleted row, or an old copy of
  the same row (or of the whole database) being put back.
- The audit log blocks edits and deletes through SQL triggers, which someone with the
  database file could remove.
- A sheet signed before results were reopened still verifies offline; compare `signed_at`
  or ask the university for the current sheet.
- Denial of service, including locking someone's account on purpose, is out of scope.
