"""Shows every security control working, one topic after another.

    python demo.py            run straight through
    python demo.py --pause    wait for Enter between topics (live presentation)

Uses a temporary copy with demo data; the real data folder is never touched.
"""

import argparse
import copy
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

import security
import sql_injection_lab
from init_system import DEMO_USERS, initialise
from server import Service, Session

PASSWORDS = {user[0]: user[3] for user in DEMO_USERS}
failures = []


def check(description, passed):
    print(f"  [{'PASS' if passed else 'FAIL'}] {description}")
    if not passed:
        failures.append(description)


class Demo:
    def __init__(self, data):
        self.data = data
        self.now = 1_000_000.0
        self.service = Service(data, clock=lambda: self.now)
        self.key_dir = data / "keys"

    def send(self, session, action, **fields):
        return self.service.handle(session, {"action": action, **fields})

    def otp(self):
        text = (self.data / "otp_outbox.txt").read_text(encoding="utf-8")
        return text.splitlines()[-1].split("your code is ")[1][:6]

    def password_step(self, username):
        session = Session()
        return session, self.send(session, "login", username=username,
                                  password=PASSWORDS[username])

    def login(self, username):
        session, reply = self.password_step(username)
        if reply.get("otp_required"):
            self.send(session, "otp", code=self.otp())
        return session

    def sql(self, statement, params=()):
        with closing(sqlite3.connect(self.data / "results.db")) as conn, conn:
            return conn.execute(statement, params).fetchall()

    # ------------------------------------------------------------ topics

    def hashing(self):
        name, stored = self.sql("SELECT username, password_hash FROM users LIMIT 1")[0]
        print(f"  In the database: {name} -> {stored}")
        check("passwords are stored only as salted bcrypt hashes", stored.startswith("$2b$"))

    def mfa(self):
        session, reply = self.password_step("t.khan")
        check("the password alone does not log a teacher in",
              reply.get("otp_required") and not self.send(session, "list_courses")["ok"])
        check("the correct code completes the login", self.send(session, "otp", code=self.otp())["ok"])
        session, _ = self.password_step("t.khan")
        self.now += security.OTP_VALID_SECONDS
        reply = self.send(session, "otp", code=self.otp())
        print(f"  After 3 minutes: {reply['error']}")
        check("an expired code is refused", "expired" in reply["error"])
        session, _ = self.password_step("t.ali")
        wrong = "000000" if self.otp() != "000000" else "111111"
        for _ in range(3):
            reply = self.send(session, "otp", code=wrong)
            print(f"  Wrong code: {reply['error']}")
        check("three wrong codes lock the account", not self.password_step("t.ali")[1]["ok"])

    def rbac(self):
        print("  Requests are sent straight to the server, without the client menu.")
        sessions = {role: self.login(name) for role, name in
                    (("student", "s.ahmed"), ("teacher", "t.khan"), ("admin", "admin"))}
        marks = {"assignment": 17, "midterm": 25, "final": 41, "reason": "demo"}
        table = [
            ("own marks", "view_results", {"student": "s.ahmed"}, "YNY"),
            ("another student's marks", "view_results", {"student": "s.noor"}, "NNY"),
            ("marks in t.khan's course", "enter_marks",
             {"course": "CS-301", "student": "s.ahmed", **marks}, "NYN"),
            ("marks in t.ali's course", "enter_marks",
             {"course": "MT-201", "student": "s.ahmed", **marks}, "NNN"),
            ("list users", "list_users", {}, "NNY"),
            ("audit log", "audit_log", {}, "NNY"),
            ("sign results", "sign_sheet", {"student": "s.ahmed"}, "NNY"),
        ]
        print(f"  {'':26}" + "".join(f"{role:10}" for role in sessions))
        correct = True
        for label, action, fields, expected in table:
            got = "".join("Y" if self.send(s, action, **fields)["ok"] else "N"
                          for s in sessions.values())
            print(f"  {label:26}" + "".join(
                f"{'allowed' if c == 'Y' else 'DENIED':10}" for c in got))
            correct = correct and got == expected
        check("every role is allowed or denied as in the permissions table", correct)

    def aes(self):
        blob = self.sql("SELECT marks_enc FROM results LIMIT 1")[0][0]
        print(f"  Marks in the database: {blob.hex()[:64]}...")
        raw = (self.data / "results.db").read_bytes()
        check("no marks or student ID numbers are readable in the file",
              b"midterm" not in raw and b"STU-900" not in raw)
        reply = self.send(self.login("s.ahmed"), "view_results")
        print(f"  The student sees: ID {reply['student_no']}, "
              + ", ".join(f"{r['course']} {r['total']} ({r['grade']})" for r in reply["results"]))
        check("the authorised student sees the plain values", reply["student_no"] == "STU-900101")

    def integrity(self):
        self.sql("UPDATE results SET marks_enc = (SELECT r.marks_enc FROM results r JOIN users u"
                 " ON u.id = r.student_id WHERE u.username = 's.noor' LIMIT 1)"
                 " WHERE student_id = (SELECT id FROM users WHERE username = 's.raza')")
        print("  Attack: s.noor's better marks were copied onto s.raza inside SQLite.")
        reply = self.send(self.login("admin"), "integrity_scan")
        print(f"  Integrity check: {reply['tampered']}")
        check("the edited row is flagged as tampered", reply["tampered"] == ["s.raza/CS-301"])

    def rsa(self):
        reply = self.send(self.login("s.ahmed"), "get_sheet")
        sheet = reply["sheet"]
        public = security.load_public_key(self.key_dir / security.SIGNING_PUBLIC)
        print(f"  Signature: {sheet['signature'][:64]}...")
        check("the genuine sheet passes", security.verify_sheet(sheet, public))
        forged = copy.deepcopy(sheet)
        forged["payload"]["results"][0]["final"] = 50
        check("a sheet with one changed mark is rejected",
              not security.verify_sheet(forged, public))
        size = (self.key_dir / security.WRAPPED_DATA_KEY).stat().st_size
        check(f"the AES key is stored wrapped with RSA-OAEP ({size} bytes)",
              size == security.RSA_BITS // 8)

    def sql_injection(self):
        sql_injection_lab.main()
        conn = sql_injection_lab.lab_database()
        attack = sql_injection_lab.PAYLOAD
        check("v1 leaks every result", len(sql_injection_lab.v1_vulnerable_search(conn, attack)) == 4)
        check("v2 returns nothing", not sql_injection_lab.v2_secure_search(conn, attack))
        check("the real login refuses it too", not self.send(
            Session(), "login", username="admin", password=attack)["ok"])
        conn.close()

    def audit(self):
        entries = self.send(self.login("admin"), "audit_log", limit=500)["entries"]
        for e in entries[:8]:
            print(f"  {e['timestamp']}  {e['user']:9} {e['action']:15} {e['target']:16}"
                  f" {e['outcome']:9} {e['detail'][:40]}")
        found = {(e["action"], e["outcome"]) for e in entries}
        check("logins, mark changes, signatures and refusals are recorded", {
            ("login", "OK"), ("enter_marks", "OK"), ("sign_sheet", "OK"),
            ("audit_log", "DENIED")} <= found)


TOPICS = [("Hashing", Demo.hashing), ("MFA", Demo.mfa), ("RBAC", Demo.rbac),
          ("AES-256-GCM", Demo.aes), ("Integrity hash", Demo.integrity),
          ("RSA signatures and key wrapping", Demo.rsa), ("SQL injection", Demo.sql_injection),
          ("Audit log", Demo.audit)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pause", action="store_true", help="wait for Enter between topics")
    pause = parser.parse_args().pause
    print("Preparing keys and demo data...")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        data = Path(folder) / "data"
        initialise(data)
        demo = Demo(data)
        try:
            for number, (title, topic) in enumerate(TOPICS, 1):
                if pause:
                    input("\nPress Enter for the next topic...")
                print(f"\n--- {number}. {title} ---")
                topic(demo)
        finally:
            demo.service.close()
    print(f"\n{len(failures)} check(s) failed." if failures else "\nAll checks passed.")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
