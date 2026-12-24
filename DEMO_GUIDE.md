# Demo guide for four presenters

About 3-4 minutes each. Present in this order, because each part uses the one before it.

| Part | Presenter | Topics |
| --- | --- | --- |
| 1 | Muhammad Hassan | Introduction, architecture, hashing, AES |
| 2 | Muhammad Anees | MFA and RBAC |
| 3 | Muhammad Abdullah Jamil | RSA signatures and tamper detection |
| 4 | Muhammad Umar | SQL injection, audit log, closing |

## Before you start

1. Double-click **Start Demo.bat** in the project folder. Three windows open:
   **Server** (explains every request), **Phone** (shows the one-time codes) and **Client**.
2. In the Server window, press **Reset demo data** and confirm. This deletes the marks and keys
   of earlier rehearsals and creates fresh ones.

The Client window has two tabs: **Client** (log in as a user) and **Attacker and checks**. On the
login page, choose a demo account from the list and the form fills itself in. Staff also need the
code from the Phone window: press **Copy code**, then paste it with Ctrl+V.

After every step, point at the Server window. It shows which check passed or failed.

## Part 1: Muhammad Hassan - introduction, hashing, AES

1. Say: "Teachers enter marks, students see only their own, and the admin signs result sheets
   that cannot be forged. Every request passes these checks on the server."
2. Server window: press **Start server**.
3. **Attacker and checks > Steal the database**: press the button.
   Say: "The thief needs no login, but gets only salted bcrypt hashes and AES ciphertext."
4. **Client** tab: log in as `s.ahmed` and press **Show results**. The real marks appear for the
   authorised student. Log out.

Likely question: *Why a salt?* Equal passwords get different hashes, so precomputed tables fail.

## Part 2: Muhammad Anees - MFA and RBAC

1. Log in as `t.ali` and type a wrong code three times. The account locks.
   Say: "A stolen password alone is not enough."
2. Log in as `t.khan` with the code from the Phone window.
3. **Enter marks**: choose course `MT-201` and save. **Refused** at *4 Ownership*: it is t.ali's course.
4. Choose course `CS-301` and save. Accepted: total 84, grade A-.
5. **Try an admin action**: press the button. **Refused** at *3 Role*.
6. **Grade change log**: press **Show** to see who changed the mark and why. Log out.

Likely question: *Why check on the server?* The client can be modified; the server cannot be bypassed.

## Part 3: Muhammad Abdullah Jamil - RSA and tamper detection

1. Log in as `admin`. **Sign results**: approve and sign `s.ahmed`.
2. **Unlock a user**: unlock `t.ali`.
3. **Integrity check**: no tampering found. Stay logged in.
4. **Attacker and checks > Forge a result sheet**: the original is VALID, the copy with one
   changed mark is INVALID.
5. **Attacker and checks > Change a mark secretly**: change `s.raza` in `CS-301`.
6. **Client** tab, **Integrity check** again: **TAMPERED: s.raza/CS-301**. Stay logged in.

Likely question: *Why is the row hash keyed?* Otherwise the attacker could recalculate it.

## Part 4: Muhammad Umar - SQL injection, audit log, closing

1. **Attacker and checks > SQL injection: search**: press the button. The weak v1 leaks every
   student; the safe v2 finds nobody.
   Say: "v1 joins the input into the SQL. v2 treats it as data."
2. **SQL injection: login**: the same attack on the real server is refused.
3. **Client** tab, **Audit log**: point out the red lines (wrong codes, refused requests, tampering
   and the attack) and the signature.
4. **Attacker and checks > Run all checks**: ends with **All checks passed**.

Likely question: *What is not covered?* Real SMS delivery, hardware key storage and denial of
service; see *Limitations* in the README.

## If something goes wrong

- **The server could not start:** another server is running. Close it, including any old
  PowerShell window with `server.py`.
- **No connection:** press **Start server**, then log in again. Sessions also end after 10 minutes
  without a click.
- **An account is locked:** wait 5 minutes, unlock it as admin, or reset the demo data.
