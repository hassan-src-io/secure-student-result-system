# Secure Student Result System: Complete Project Explanation

## 1. Project Purpose

The Secure Student Result System is a Python laboratory project for storing and managing student academic records. It demonstrates secure authentication, authorization, encryption, integrity checking, digital signatures and auditing.

The project has four main actors:

| Actor | Responsibilities |
|---|---|
| Student | View their own results and signed result sheet |
| Teacher | Enter marks, view course results and inspect grade changes |
| Admin | Manage users/courses/enrolments, sign results, reopen sheets and view audit records |
| System server | Authenticate users and enforce every security and authorization rule |

The system uses:

- Python client, as windows or in the console
- Python socket server
- SQLite database
- TLS network encryption
- bcrypt password hashing
- MFA with OTP
- AES-256-GCM encryption
- HMAC-SHA-256 integrity checks
- RSA-PSS digital signatures
- RSA-OAEP key wrapping

Important files:

| File | Purpose |
|---|---|
| `client.py` | Console interface and TLS client |
| `server.py` | Socket server, authentication, authorization and application actions |
| `database.py` | SQLite schema and parameterized database operations |
| `security.py` | Cryptographic implementation |
| `init_system.py` | Creates keys, database and demo data |
| `otp_viewer.py` | Simulates an SMS or email OTP receiver |
| `verify_sheet.py` | Verifies and displays a signed result sheet offline |
| `sql_injection_lab.py` | Demonstrates vulnerable and secure SQL separately |
| `gui.py` | Server, Phone and Client windows for the demonstration |
| `Start Demo.bat` | Opens the three windows with a double-click |
| `DEMO_GUIDE.md`, `DEMO_GUIDE.pdf` | Demonstration steps, divided between the four group members |
| `demo.py` | Runs a self-check of the security controls |

---

# 2. Overall Architecture

```text
Client (window or console)
      |
      | JSON messages over TLS
      v
Socket and TLS Server
      |
      | Request validation
      v
Service / Authorization Layer
      |
      | Role and ownership checks
      v
Database Access Layer
      |
      v
SQLite Database + Cryptographic Keys
```

## Console client

`client.py`:

- Displays role-specific menus.
- Sends JSON objects over a TCP connection.
- Uses password masking where supported.
- Always uses TLS.
- Uses the RSA public key to verify offline result sheets.

## Demonstration windows

`gui.py` opens three separate programs:

- **Server window:** starts and stops the server, and explains which check each request passed or failed.
- **Phone window:** shows the one-time codes, like an SMS on a staff member's phone.
- **Client window:** log in with a menu for each role, and a second tab with the attacks and checks.

The windows add no security rules of their own. The Client window sends the same requests over the same TLS connection as `client.py`, and the server runs the same code from `server.py` and `security.py`.

## Server

`server.py`:

- Accepts connections and starts one thread per connection.
- Limits the system to 50 simultaneous connections.
- Reads one JSON object per line.
- Limits each request to 16 KB.
- Applies authentication, MFA, role checks and ownership checks.
- Runs database operations inside transactions.

## Database

`database.py`:

- Stores records in `data/results.db`.
- Uses parameterized SQL queries.
- Uses foreign-key enforcement.
- Uses a lock-protected shared SQLite connection.
- Uses transactions for atomic operations.
- Protects the audit table with update and delete triggers.

## Security module

`security.py`:

- Hashes passwords.
- Generates and validates OTPs.
- Generates and loads RSA keys.
- Wraps the AES key.
- Encrypts and decrypts fields.
- Creates HMACs.
- Signs and verifies result sheets.
- Configures TLS.

---

# 3. Database Structure

## `users`

Stores:

- Username
- Full name
- Role
- Password bcrypt hash
- Encrypted student ID number
- Active/disabled status
- Password failure count
- OTP failure count
- Account lock expiry

Roles are restricted to:

- `student`
- `teacher`
- `admin`

## `courses`

Stores:

- Course code
- Course title
- Credit hours
- Assigned teacher

## `enrolments`

Links students to courses.

It acts as a many-to-many relationship:

- One student can enrol in several courses.
- One course can contain several students.

## `results`

Stores:

- Student ID
- Course ID
- AES-GCM ciphertext containing assignment, midterm and final marks
- Updating teacher
- Update timestamp
- HMAC-SHA-256 row hash

## `grade_changes`

Stores an encrypted history entry containing:

- Old marks or `TAMPERED`
- New marks
- Change reason
- Student
- Course
- Teacher
- Timestamp

## `result_sheets`

Stores:

- Student
- AES-GCM encrypted signed sheet
- Signing admin
- Signing timestamp

## `otp_codes`

Stores:

- User
- HMAC-SHA-256 OTP hash
- OTP expiry time

## `audit_log`

Stores:

- Timestamp
- Username
- Action
- Target
- Outcome
- Safe explanatory detail

The audit log does not store marks. It records activity and status.

---

# 4. Initialization Data Flow

Running:

```powershell
python init_system.py
```

creates the system as follows:

```text
Create data directory
        |
        v
Restrict directory permissions
        |
        v
Generate RSA signing key pair
        |
        v
Generate RSA wrapping key pair
        |
        v
Generate AES-256 data key
        |
        v
Wrap AES key using RSA-OAEP
        |
        v
Generate self-signed TLS certificate
        |
        v
Create SQLite database
        |
        v
Create bcrypt password hashes
        |
        v
Create demo users, courses and enrolments
        |
        v
Encrypt and store demo marks
```

The initialization code refuses to modify an existing non-empty `data` directory. This prevents accidental key replacement and loss of existing results.

---

# 5. Complete Runtime Data Flow

## Step 1: Client connects

```text
Client
  -> TCP connection to 127.0.0.1:5443
  -> Certificate verification
  -> TLS 1.2 or newer handshake
  -> Secure application connection
```

The server loads:

- `tls_cert.pem`
- `tls_key.pem`

The client loads and trusts `tls_cert.pem`.

TLS is self-signed for the lab, but the client verifies the exact trusted certificate and the requested hostname/IP address.

The TLS configuration is in `security.py`.

---

## Step 2: Password login

The client sends:

```json
{
  "action": "login",
  "username": "t.khan",
  "password": "Teacher-Lab-2026"
}
```

The server:

1. Clears any previous session state.
2. Validates the username and password types.
3. Looks up the account.
4. Verifies the bcrypt hash.
5. Checks whether the account is active.
6. Checks whether the account is locked.
7. Records the login attempt in the audit log.

Unknown users are checked against a dummy bcrypt hash. This makes unknown-user and known-user login checks take similar bcrypt costs.

Every failed password login receives the same generic answer, whatever the reason:

```text
Wrong username or password, or the account is locked.
```

The exact private reason is stored in the audit log.

---

## Step 3: OTP verification

Student accounts complete login after the password.

Teacher and admin accounts require a second factor:

```text
Password verified
        |
        v
Generate 6-digit OTP
        |
        v
HMAC-hash the OTP with the user ID
        |
        v
Store only the OTP hash and expiry
        |
        v
Write code to otp_outbox.txt
        |
        v
Phone window (or otp_viewer.py) displays it
        |
        v
User sends code
        |
        v
Server performs constant-time HMAC comparison
        |
        v
OTP is deleted after successful use
```

The OTP plaintext is not stored in SQLite.

The OTP:

- Contains six digits.
- Uses Python's cryptographic random generator.
- Expires after 180 seconds.
- Is valid once.
- Is cancelled by any newer OTP.
- Is counted against a per-account OTP failure count.

---

## Step 4: Request pipeline

Every action except `login` and `otp` follows this sequence:

```text
Request received
      |
      v
JSON and size validation
      |
      v
Re-read user from database
      |
      v
Check account exists and is active
      |
      v
Check password hash has not changed
      |
      v
Check action exists
      |
      v
Check role permission
      |
      v
Check ownership or course assignment
      |
      v
Execute database transaction
      |
      v
Add audit record
      |
      v
Return JSON response
```

This revalidates the account on every request. Therefore:

- Changing a password invalidates older sessions.
- Disabling a user ends their existing session.
- Resetting a password ends the old session.

---

## Step 5: Entering marks

```text
Teacher enters marks
        |
        v
Server identifies teacher
        |
        v
Server checks teacher owns the course
        |
        v
Server confirms student is enrolled
        |
        v
Server refuses if results are signed/final
        |
        v
Server validates 0..maximum ranges
        |
        v
Marks are AES-256-GCM encrypted
        |
        v
Row HMAC-SHA-256 is calculated
        |
        v
Ciphertext and HMAC are stored
        |
        v
Grade change is encrypted and stored
        |
        v
Audit log records that a change happened
```

Mark limits:

| Component | Maximum |
|---|---:|
| Assignment | 20 |
| Midterm | 30 |
| Final | 50 |

The old marks, new marks and reason are also AES-GCM encrypted in the grade-change record.

---

## Step 6: Viewing marks

```text
User requests results
        |
        v
Server re-authenticates session
        |
        v
Role check
        |
        v
Ownership check
        |
        v
Verify row HMAC
        |
        v
Decrypt AES-GCM ciphertext
        |
        v
Calculate grade and GPA
        |
        v
Send approved data to client
        |
        v
Audit the access
```

The ownership rules are:

- A student may request only their own username.
- An admin may request any student.
- A teacher may view only courses assigned to them.

---

## Step 7: Signing a result sheet

```text
Admin chooses Sign Sheet
        |
        v
Load all of student's course results
        |
        v
Detect missing or tampered marks
        |
        v
Validate and decrypt student ID
        |
        v
Create canonical JSON sheet payload
        |
        v
RSA-PSS-SHA256 sign payload
        |
        v
Store signature and payload
        |
        v
AES-GCM encrypt the stored sheet
        |
        v
Mark results as final
```

After signing:

- Teachers cannot normally change marks.
- Students cannot self-approve or change their records.
- The admin must reopen the sheet before changes are allowed.

An exported sheet can be verified offline using `verify_sheet.py`. Offline verification requires only:

- The JSON result sheet
- `signing_public.pem`

It does not need the server or the signing private key.

---

# 6. Information Security Concepts

## 6.1 Confidentiality

**Meaning:** Data should be readable only by authorized people.

Used for:

- Network traffic
- Passwords
- Marks
- Student ID numbers
- Grade-change records
- Stored result sheets
- OTP values

Used through:

- TLS for network confidentiality
- AES-256-GCM for database field confidentiality
- bcrypt for password protection
- HMAC for OTP protection
- RSA-OAEP for AES key protection

AES-GCM protects both confidentiality and integrity.

The AES implementation is in `security.py`.

---

## 6.2 Integrity

**Meaning:** Data must not be changed without detection.

The project uses three integrity mechanisms:

### AES-GCM authentication

AES-GCM creates an authentication tag. If ciphertext or its associated context is modified, decryption fails.

Each encrypted value is tied to a context string:

```text
marks:student_id:course_id
student_no:student_id
change:student_id:course_id
sheet:student_id
```

This prevents copying an encrypted value from one record to another.

### Row-level HMAC

Each mark row includes:

```text
HMAC-SHA-256(
    row-integrity-key,
    student_id + course_id + ciphertext + updater + update timestamp
)
```

The row-integrity key is separately derived:

```text
HMAC(data_key, "srs/row-hash")
```

This detects modification of a mark row or its database metadata.

### RSA-PSS digital signatures

Signed result sheets use:

- RSA 3072-bit signing key
- PSS padding
- SHA-256 hashing

The signature detects modification of the sheet and allows verification without the private key.

---

## 6.3 Availability

**Meaning:** Legitimate users should be able to access the system.

Measures include:

- A maximum of 50 simultaneous connections
- 240-second login timeout
- 600-second logged-in idle timeout
- 16 KB maximum request size
- SQLite transactions
- Database connection locking

Limitations:

- No load balancing
- No distributed database
- No replication
- No cloud failover
- No external backup service
- No complete denial-of-service protection

The project therefore demonstrates basic availability controls, not a production high-availability architecture.

---

## 6.4 Authentication

**Meaning:** Verify that a person or account is genuinely who they claim to be.

The system uses:

1. Password authentication
2. MFA for teachers and administrators
3. Session revalidation on every request
4. Account activation and lock status

Students use password authentication.

Teachers and administrators use:

- Password: something the user knows
- OTP: something delivered to the user

This reduces damage from stolen passwords.

---

## 6.5 Password Hashing

Passwords use bcrypt:

- Cost/work factor: 12
- Random salt for every password
- Slow verification
- Stored hash begins with `$2b$`

Plaintext passwords are not stored.

Password policy:

- Minimum 12 characters
- Maximum 72 bytes
- NUL characters refused

Bcrypt makes brute-force password guessing expensive.

---

## 6.6 Timing-Resistance

Unknown usernames are checked against a dummy bcrypt hash.

This prevents obvious timing differences between:

- A nonexistent username
- An existing username with a wrong password

The client always receives a generic login error.

The server stores the exact login result privately in the audit log.

---

## 6.7 Multi-Factor Authentication

OTP properties:

- Six random digits
- Three-minute expiry
- HMAC-hashed before storage
- Bound to user ID
- One-time use
- Automatically replaced by a newer OTP
- Wrong attempts counted per account

Three wrong OTP attempts lock the account for five minutes.

Requesting a new OTP does not reset the OTP failure count.

---

## 6.8 Role-Based Access Control

**RBAC** assigns permissions based on the account role.

The server permission matrix is in `PERMISSIONS` in `server.py`.

| Action | Student | Teacher | Admin |
|---|---:|---:|---:|
| Logout | Yes | Yes | Yes |
| Change password | Yes | Yes | Yes |
| View own results | Yes | No | Through lookup |
| Enter marks | No | Yes | No |
| View course results | No | Yes | No |
| Manage users | No | No | Yes |
| Create courses | No | No | Yes |
| Sign results | No | No | Yes |
| Reopen results | No | No | Yes |
| View audit log | No | No | Yes |

The server always checks the role again. It does not trust the menu, which is only a client convenience.

The role comes from the database, not from the incoming JSON request.

---

## 6.9 Least Privilege

**Least privilege** means each actor receives only the permissions needed for their function.

Examples:

- Students cannot enter marks.
- Students cannot view another student's records.
- Teachers cannot manage users.
- Teachers can only enter marks in their own courses.
- Only admins can sign or reopen sheets.
- Only admins can view the audit log.

This is implemented both by role checks and by ownership checks.

---

## 6.10 Ownership-Based Authorization

Even with the correct role, additional ownership restrictions apply.

Student rule:

```text
Student role
AND
Requested student == session student
```

Teacher rule:

```text
Teacher role
AND
Course.teacher_id == session teacher ID
```

Without both conditions, access is denied.

---

## 6.11 Separation of Duties

Mark entry and final approval are performed by different roles:

- Teacher enters or changes marks.
- Admin reviews and signs results.

After signing:

- Marks become final.
- Normal marking operations refuse to modify them.
- The admin must explicitly reopen the sheet.

This helps prevent a single teacher from entering and approving a result without review.

---

## 6.12 Auditability and Accountability

The audit log records:

- Timestamp
- Username
- Action
- Target
- Outcome
- Detail

Examples:

- Successful login
- Failed login
- Entered marks
- Signed sheet
- Reopened sheet
- Disabled user
- Viewed audit log

Marks are intentionally excluded from audit records.

The audit table has SQL triggers that reject ordinary updates and deletes.

This makes the table append-only for normal SQLite operations.

A server operator with complete database access could still remove or bypass the triggers, so this is not a complete external audit system.

---

## 6.13 Defense in Depth

Defense in depth means no single security control is relied upon exclusively.

For marks, the project combines:

- TLS network protection
- Password authentication
- MFA
- Role authorization
- Ownership authorization
- Input validation
- AES-GCM encryption
- HMAC integrity
- Signed final sheets
- Audit logging

One control failing does not automatically remove every protection.

---

## 6.14 Parameterized SQL

Real database operations use `?` placeholders.

Example:

```python
SELECT * FROM users WHERE username = ?
```

The value is passed separately:

```python
conn.execute(sql, (username,))
```

The database therefore treats input as data rather than SQL syntax.

The weak SQL lab is isolated in `sql_injection_lab.py` and uses a throw-away in-memory database.

---

## 6.15 SQL Injection

The vulnerable SQL lab demonstrates:

```text
' OR '1'='1
```

If a vulnerable query joins this value directly into SQL, it can become:

```sql
WHERE student = '' OR '1'='1'
```

Because `'1'='1'` is always true, the query may return every student.

The secure query uses:

```sql
WHERE student = ?
```

The payload is searched as literal text, not interpreted as SQL logic.

The real database never uses concatenated SQL for application values.

---

## 6.16 Input Validation

The server validates:

- JSON object format
- Action string
- Username format
- Password data type and length
- Printable text fields
- Mark types and ranges
- Course code format
- Credit-hour range
- Audit-log limits
- UTF-8 encodability
- Maximum request size

The marks validation rejects:

- Boolean values
- Negative values
- Values above their limits
- NaN
- Infinity

Validation happens at the server, not only in the client.

---

## 6.17 Account Lockout

Password failures:

- Maximum: five
- Lock period: five minutes
- Lock state: stored in SQLite

OTP failures:

- Maximum: three
- Lock period: five minutes
- Counter: stored per account

After a wrong password, the user receives only a generic error. After a wrong OTP, the user is told how many tries are left, because the password was already correct.

The audit log contains the exact reason.

Lockout reduces guessing but can also allow attackers to deny access to other users by intentionally causing lockouts.

---

## 6.18 Secure Session Management

A session belongs to one network connection.

The server stores:

- User ID
- Password hash
- Authenticated state

It never accepts a role or user ID from the client as trusted session state.

On every request:

- The account is reloaded.
- The account must be active.
- The password hash must still match.

This prevents stale sessions surviving deactivation or password changes.

---

## 6.19 TLS

The connection uses:

- TLS 1.2 minimum
- TCP port 5443
- Server certificate
- Server private key
- Client certificate trust

TLS provides:

- Server authentication
- Encryption
- Data integrity
- Protection against passive interception

The server has no unencrypted mode. A client that does not use TLS cannot talk to it.

---

## 6.20 RSA Digital Signatures

Result sheets use RSA-PSS-SHA256.

There are two related keys:

| Key | Purpose |
|---|---|
| Signing private key | Signs result sheets |
| Signing public key | Verifies result sheets |

Only the private key can create valid signatures.

Anyone with the public key can verify a sheet.

The public key does not allow signing.

The canonical signed payload is:

- Sorted by key
- Serialized as compact JSON
- ASCII encoded
- Prefixed with a project-specific context

Duplicate JSON keys are rejected during offline verification.

---

## 6.21 RSA-OAEP Key Wrapping

The project generates a separate 256-bit AES data key.

The AES key is encrypted using RSA-OAEP:

```text
AES data key
      |
      v
RSA public wrapping key
      |
      v
data_key.wrapped
```

The server loads the wrapping private key and unwraps the AES key at startup.

Purpose-specific keys are then derived:

```text
HMAC(AES data key, "srs/row-hash")
HMAC(AES data key, "srs/otp-hash")
```

This prevents the OTP and row-integrity functions from using exactly the same key material.

---

## 6.22 Key Separation

The project separates cryptographic responsibilities:

| Key | Purpose |
|---|---|
| Signing private key | Sign result sheets |
| Signing public key | Verify sheets |
| Wrapping private key | Unwrap AES data key |
| TLS private key | Secure network connection |
| AES data key | Encrypt database fields |
| Row HMAC key | Detect mark-row changes |
| OTP HMAC key | Protect OTP values |

Key separation reduces damage from theft of one key.

---

## 6.23 Encryption at Rest

The project encrypts specific fields:

- Marks
- Student ID numbers
- Grade changes
- Stored result sheets

It does not encrypt the entire SQLite database file.

Metadata remains visible:

- Internal database IDs of students and courses (not the student ID numbers)
- Full names
- Course codes and titles
- Update timestamps
- Usernames
- Roles
- Audit action names

This is field-level encryption, not full-database encryption.

---

## 6.24 Digital Signature vs HMAC

| Mechanism | Purpose | Verifier needs |
|---|---|---|
| HMAC | Detect server-database changes | Shared secret key |
| AES-GCM | Protect and authenticate encrypted fields | Shared secret key |
| RSA signature | Independent/offline document verification | Public key only |

HMAC and AES-GCM require secret key access.

RSA signatures allow public offline verification.

---

## 6.25 Database Transactions

Operations use:

- `BEGIN IMMEDIATE`
- `COMMIT`
- `ROLLBACK`

Example:

```text
Enter marks
  -> Validate
  -> Encrypt marks
  -> Update result
  -> Insert grade-change record
  -> Insert audit record
  -> Commit
```

If an operation fails, the database rolls back all related changes.

This prevents partial database updates.

---

## 6.26 Immutability of Signed Results

Once signed:

- Normal mark entry is refused.
- Student enrolment is refused.
- A second sheet cannot replace it until reopened.

Reopening requires:

- Admin role
- Student name
- Reopening reason
- Deletion of the existing signed-sheet reference

The reason is stored in the audit log.

---

# 7. Demonstration

Double-click `Start Demo.bat`, then press **Reset demo data** and **Start server** in the Server window. `DEMO_GUIDE.md` has the full steps for each presenter.

| Topic | Where in the Client window | What it shows |
|---|---|---|
| Hashing and AES | Attacker and checks > Steal the database | Only bcrypt hashes and ciphertext are in the file |
| MFA | Log in as a teacher or the admin | The password alone is not enough; three wrong codes lock the account |
| RBAC | Teacher > Try an admin action | Refused at the role check |
| Ownership | Teacher > Enter marks, with `MT-201` as `t.khan` | Refused at the ownership check |
| RSA signature | Admin > Sign results, then Attacker and checks > Forge a result sheet | The original is valid, the changed copy is invalid |
| Integrity hash | Attacker and checks > Change a mark secretly, then Admin > Integrity check | The changed row is reported as `TAMPERED` |
| SQL injection | Attacker and checks > SQL injection: search | v1 leaks every result, v2 returns nothing |
| Audit log | Admin > Audit log | Logins, changes, signatures and refusals |

`demo.py`, or **Run all checks** in the Client window, tests every topic automatically.

---

# 8. SQL Injection Demonstration

The weak search function builds SQL:

```python
"SELECT student, course, marks FROM results "
"WHERE student = '" + student + "'"
```

Normal input:

```text
s.ahmed
```

produces:

```sql
WHERE student = 's.ahmed'
```

Attack input:

```text
' OR '1'='1
```

produces:

```sql
WHERE student = '' OR '1'='1'
```

This condition is true for every result.

The secure implementation uses:

```sql
WHERE student = ?
```

and passes the attacker value separately as a parameter.

---

# 9. Tampering Demonstration

## Mark tampering

If an attacker directly changes `marks_enc` in SQLite:

1. The server loads the row.
2. It recalculates the row HMAC.
3. It compares the result with the stored HMAC.
4. The values do not match.
5. The mark is reported as `TAMPERED`.
6. Signing the student's sheet is refused.

## Result-sheet tampering

If the exported JSON sheet is changed:

1. The canonical payload changes.
2. RSA-PSS verification fails.
3. The sheet is reported invalid.

The verifier cannot accept the modified sheet without a valid signature from the private signing key.

---

# 10. AAA Security Model

| Concept | Meaning | Implementation |
|---|---|---|
| Authentication | Who are you? | Password and OTP |
| Authorization | What may you do? | RBAC and ownership checks |
| Accounting | What did you do? | Audit log |

Authentication verifies identity.

Authorization determines allowed actions.

Accounting records security-relevant events.

---

# 11. CIA Triad

| CIA element | Implementation |
|---|---|
| Confidentiality | TLS, AES-GCM, bcrypt, HMAC, RSA key wrapping |
| Integrity | AES-GCM authentication tags, row HMAC, RSA signatures, audit log |
| Availability | Bounded connections, timeouts, request limits, SQLite transactions |

---

# 12. Example: Student Views Their Results

Suppose Omar wants to view his marks:

```text
Omar opens the client
        |
        v
Client opens TLS connection to port 5443
        |
        v
Omar enters s.ahmed and his password
        |
        v
Server verifies bcrypt password
        |
        v
Server marks connection authenticated
        |
        v
Omar requests view_results
        |
        v
Server obtains role = student
        |
        v
Server verifies student = s.ahmed
        |
        v
Server loads course rows
        |
        v
Server verifies row HMAC
        |
        v
Server decrypts AES-GCM marks
        |
        v
Server calculates total, grade and GPA
        |
        v
Client receives only approved data
        |
        v
Server writes view_results to audit log
```

This combines:

- TLS confidentiality
- bcrypt authentication
- RBAC
- ownership authorization
- AES encryption
- HMAC integrity
- audit accountability

---

# 13. Example: Teacher Enters Marks

```text
Teacher t.khan logs in
        |
        v
Password verified
        |
        v
OTP verified
        |
        v
Teacher selects CS-301
        |
        v
Server verifies CS-301 belongs to t.khan
        |
        v
Server verifies student is enrolled
        |
        v
Server verifies the student's sheet is not signed
        |
        v
Server validates mark ranges
        |
        v
Server AES-encrypts marks
        |
        v
Server creates row HMAC
        |
        v
Server stores marks and grade-change history
        |
        v
Server writes audit event
```

---

# 14. Example: Admin Signs a Sheet

```text
Admin logs in with password and OTP
        |
        v
Admin selects student
        |
        v
Server loads every enrolled course
        |
        v
Server rejects missing or tampered marks
        |
        v
Server calculates grades and GPA
        |
        v
Server creates sheet payload
        |
        v
Server RSA-signs the payload
        |
        v
Server AES-encrypts the complete sheet
        |
        v
Student sheet is marked final
        |
        v
Admin action is recorded in audit log
```

---

# 15. Security Limitations

This project is a laboratory implementation, not a production university system.

It has these limitations:

- Private keys are files, not hardware security modules.
- The TLS certificate is self-signed.
- OTP delivery is simulated through a local file.
- The entire SQLite file is not transparently encrypted.
- Audit logs are not stored at an external SIEM or central log server.
- Audit SQL triggers do not protect against an attacker who controls the server OS and database file.
- Row HMACs do not detect restoration of an older valid database copy.
- Row HMACs do not detect deletion of an entire row or database section.
- There is no key escrow or formal key-rotation process.
- Account lockout can enable denial of service.
- There is no multi-user approval workflow.
- There is no cloud or distributed high-availability layer.
- The weak v1 queries in `sql_injection_lab.py` are intentionally insecure and must never be copied into the real system.

---

# 16. Important File Locations

```text
data/
  otp_outbox.txt
  results.db
  keys/
    signing_private.pem
    signing_public.pem
    wrapping_private.pem
    data_key.wrapped
    tls_key.pem
    tls_cert.pem
```

Recommended handling:

- Never share private PEM keys.
- Share `tls_cert.pem` only with expected clients.
- Share `signing_public.pem` with sheet verifiers.
- Keep `data/` restricted to the server OS account.
- Use `SRS_KEY_PASSPHRASE` for additional private-key file encryption.
- Never copy the signing or wrapping private keys to a client.

---

# 17. Core Security Conclusion

The project follows the principle:

> Never trust the client.

Every critical operation is repeated and enforced by the server:

- Validate the request.
- Reauthenticate the account.
- Recheck account status.
- Recheck the role.
- Recheck ownership.
- Validate all values.
- Protect stored information.
- Detect tampering.
- Record the action.

This creates a layered system in which network security, cryptography, authorization, integrity detection and auditability work together.
