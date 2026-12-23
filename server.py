"""Socket server for the Secure Student Result System.

    python server.py               hardened: TLS on one port (5443)
    python server.py --lab-v1      deliberately weak, for the Nmap, Wireshark and
                                   SQL injection demonstrations only

Protocol: one JSON object per line in each direction. Every request goes through
Service.handle(), which checks the login, the OTP and the role before any
handler can touch the data.
"""

import argparse
import ipaddress
import json
import re
import socket
import sqlite3
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

import security
from database import Database, utc_now
from security import KeyRing, TamperedError

DEFAULT_DATA = Path(__file__).resolve().parent / "data"
TLS_PORT = 5443
PLAIN_PORT = 5000
UNNEEDED_PORTS = {5001: b"SRS debug console v1 (no login)\n", 5002: b"SRS backup service v1\n"}

MAX_REQUEST_BYTES = 16 * 1024
MAX_CONNECTIONS = 50
LOGIN_TIMEOUT = 240      # seconds a connection may stay without a finished login
IDLE_TIMEOUT = 600       # seconds a logged-in connection may stay silent
LOGIN_MAX_FAILURES = 5
LOCK_SECONDS = 300

MARK_LIMITS = {"assignment": 20, "midterm": 30, "final": 50}
GRADES = [(85, "A", 4.0), (80, "A-", 3.7), (75, "B+", 3.3), (70, "B", 3.0),
          (65, "B-", 2.7), (60, "C+", 2.3), (55, "C", 2.0), (50, "D", 1.0), (0, "F", 0.0)]

BAD_LOGIN = "Wrong username or password, or the account is locked."


class RequestError(Exception):
    """The request is invalid; the message is safe to show to the client."""
    outcome = "FAILED"


class AccessDenied(RequestError):
    outcome = "DENIED"


def grade_for(total):
    return next((letter, points) for minimum, letter, points in GRADES if total >= minimum)


def text_field(request, name, max_length=100):
    value = request.get(name)
    if not isinstance(value, str) or not value.strip():
        raise RequestError(f"'{name}' is required.")
    value = value.strip()
    if len(value) > max_length or not value.isprintable():
        raise RequestError(f"'{name}' is not valid.")
    return value


def password_field(request, name):
    value = request.get(name)
    if not isinstance(value, str):
        raise RequestError(f"'{name}' is required.")
    return value


def is_storable(request):
    """JSON can carry broken Unicode that neither SQLite nor bcrypt accepts."""
    try:
        json.dumps(request, ensure_ascii=False).encode()
        return True
    except (ValueError, RecursionError):
        return False


class Session:
    """Login state of one connection. Never sent to, or set by, the client."""

    def __init__(self, address="local"):
        self.address = address
        self.clear()

    def clear(self):
        self.user_id = None
        self.password_hash = None
        self.authenticated = False


class Service:
    """The application itself, independent of sockets."""

    def __init__(self, data_dir, clock=time.time):
        data_dir = Path(data_dir)
        self.db = Database(data_dir / "results.db")
        self.keys = KeyRing(data_dir / "keys")
        self.otp_outbox = data_dir / "otp_outbox.txt"
        self.clock = clock
        # Checked when the username is unknown, so both cases take equally long.
        self._dummy_hash = security.hash_password("no such user")

    def close(self):
        self.db.close()

    # -------------------------------------------------- request pipeline

    def handle(self, session, request):
        """Password check -> OTP check -> role check -> handler."""
        actor = "-"
        action = "?"
        target = ""
        try:
            if (not isinstance(request, dict) or not isinstance(request.get("action"), str)
                    or not is_storable(request)):
                raise RequestError("Malformed request.")
            action = request["action"][:40]
            target = "/".join(str(request[k])[:60] for k in ("username", "student", "course")
                              if isinstance(request.get(k), str))
            if action == "login":
                actor = str(request.get("username"))[:60]
                return self.login(session, request)
            if action == "otp":
                return self.check_otp(session, request)

            user = self._current_user(session)
            actor = user["username"]
            if action not in PERMISSIONS:
                raise RequestError("Unknown action.")
            roles, handler = PERMISSIONS[action]
            if user["role"] not in roles:
                raise AccessDenied(f"Access denied: a {user['role']} may not do this.")
            with self.db.transaction():
                return {"ok": True, **(handler(self, session, user, request) or {})}
        except RequestError as exc:
            self.db.audit(actor, action, target, exc.outcome, str(exc))
            return {"ok": False, "error": str(exc)}
        except Exception:
            traceback.print_exc()
            self.db.audit(actor, action, target, "ERROR", "internal error")
            return {"ok": False, "error": "Internal server error."}

    def _current_user(self, session):
        """Re-read the account on every request, so that disabling a user or
        resetting a password ends the sessions that are already open."""
        if not session.authenticated:
            raise AccessDenied("Please log in first.")
        user = self.db.user_by_id(session.user_id)
        if not user or not user["active"] or user["password_hash"] != session.password_hash:
            session.clear()
            raise AccessDenied("Your session has ended. Please log in again.")
        return user

    # ----------------------------------------------------- login and OTP

    def login(self, session, request):
        session.clear()
        username = text_field(request, "username", 60)
        password = password_field(request, "password")
        user = self.db.user_by_name(username)
        # Outside the transaction: bcrypt is slow on purpose.
        correct = security.verify_password(
            password, user["password_hash"] if user else self._dummy_hash)

        with self.db.transaction():
            user = self.db.user_by_name(username)  # may have changed meanwhile
            if not user:
                failure = "unknown user"
            elif not user["active"]:
                failure = "account disabled"
            elif user["locked_until"] > self.clock():
                failure = "account locked"
            elif not correct:
                failures = user["login_failures"] + 1
                locked = failures >= LOGIN_MAX_FAILURES
                self.db.set_login_state(
                    user["id"], 0 if locked else failures, user["otp_failures"],
                    self.clock() + LOCK_SECONDS if locked else 0)
                failure = "wrong password" + (", account now locked" if locked else "")
            else:
                failure = None
                self.db.set_login_state(user["id"], 0, user["otp_failures"], 0)
            # The log gets the exact reason, the client only a general one.
            self.db.audit(username, "login", session.address,
                          "FAILED" if failure else "OK", failure or "password correct")
            if failure:
                return {"ok": False, "error": BAD_LOGIN}

            session.user_id = user["id"]
            session.password_hash = user["password_hash"]
            if user["role"] == "student":
                session.authenticated = True
                return self._welcome(user)
            self._send_otp(user)
            return {"ok": True, "otp_required": True}

    def _send_otp(self, user):
        code = self.keys.new_otp()
        self.db.save_otp(user["id"], self.keys.hash_otp(user["id"], code),
                         self.clock() + security.OTP_VALID_SECONDS)
        # Simulated SMS/e-mail: see otp_viewer.py
        with open(self.otp_outbox, "a", encoding="utf-8") as outbox:
            outbox.write(f"{utc_now()}  To {user['username']}: your code is {code}"
                         f" (valid {security.OTP_VALID_SECONDS // 60} minutes)\n")

    def check_otp(self, session, request):
        if session.user_id is None or session.authenticated:
            raise AccessDenied("Enter your username and password first.")
        code = request.get("code")
        code = code.strip() if isinstance(code, str) else ""
        with self.db.transaction():
            user = self.db.user_by_id(session.user_id)
            stored = self.db.otp(user["id"])
            if (not user["active"] or user["locked_until"] > self.clock()
                    or user["password_hash"] != session.password_hash):
                session.clear()
                error = "Account is locked. Try again later."
            elif not stored:
                session.clear()
                error = "This code is no longer valid. Log in again."
            elif stored["expires_at"] <= self.clock():
                self.db.delete_otp(user["id"])
                session.clear()
                error = "This code has expired. Log in again for a new one."
            elif not self.keys.otp_matches(stored["code_hash"], user["id"], code):
                # Counted per account, so asking for a new code gives no new tries.
                failures = user["otp_failures"] + 1
                left = security.OTP_MAX_ATTEMPTS - failures
                if left > 0:
                    self.db.set_login_state(user["id"], 0, failures, 0)
                    error = f"Wrong code. Tries left: {left}."
                else:
                    self.db.set_login_state(user["id"], 0, 0, self.clock() + LOCK_SECONDS)
                    self.db.delete_otp(user["id"])
                    session.clear()
                    error = (f"Wrong code {security.OTP_MAX_ATTEMPTS} times. The account is"
                             f" locked for {LOCK_SECONDS // 60} minutes.")
            else:
                error = None
                self.db.delete_otp(user["id"])  # one-time: cannot be used again
                self.db.set_login_state(user["id"], 0, 0, 0)
                session.authenticated = True
            self.db.audit(user["username"], "otp", session.address,
                          "FAILED" if error else "OK", error or "login complete")
            if error:
                return {"ok": False, "error": error, "login_again": session.user_id is None}
            return self._welcome(user)

    @staticmethod
    def _welcome(user):
        return {"ok": True, "username": user["username"], "full_name": user["full_name"],
                "role": user["role"]}

    # ----------------------------------------------------------- helpers

    def _student(self, username):
        student = self.db.user_by_name(username)
        if not student or student["role"] != "student":
            raise RequestError("No such student.")
        return student

    def _own_or_admin_student(self, user, request):
        """Ownership rule: students reach only themselves, the admin anyone."""
        if user["role"] == "student":
            if request.get("student") not in (None, user["username"]):
                raise AccessDenied("Access denied: you may only see your own results.")
            return user
        return self._student(text_field(request, "student"))

    def _course(self, request):
        course = self.db.course_by_code(text_field(request, "course", 20).upper())
        if not course:
            raise RequestError("No such course.")
        return course

    def _own_course(self, user, request):
        """Ownership rule: teachers reach only the courses assigned to them."""
        course = self.db.course_by_code(text_field(request, "course", 20).upper())
        if not course or course["teacher_id"] != user["id"]:
            raise AccessDenied("Access denied: this is not one of your courses.")
        return course

    def _read_marks(self, row):
        """Check the row hash, then decrypt. Raises TamperedError."""
        if not self.keys.row_hash_matches(
                row["row_hash"], row["student_id"], row["course_id"], row["marks_enc"],
                row["updated_by"], row["updated_at"]):
            raise TamperedError("Row hash does not match")
        return self.keys.decrypt(
            row["marks_enc"], f"marks:{row['student_id']}:{row['course_id']}")

    def _result_line(self, actor, student, course):
        """One course result, with its grade, or marked pending / tampered."""
        line = {"course": course["code"], "title": course["title"],
                "credit_hours": course["credit_hours"], "status": "ok"}
        row = self.db.result(student["id"], course["id"])
        if not row:
            return {**line, "status": "pending"}
        try:
            marks = self._read_marks(row)
        except TamperedError as exc:
            self.db.audit(actor, "integrity_check",
                          f"{student['username']}/{course['code']}", "TAMPERED", str(exc))
            return {**line, "status": "TAMPERED"}
        total = round(sum(marks.values()), 2)
        letter, points = grade_for(total)
        return {**line, **marks, "total": total, "grade": letter, "points": points}

    @staticmethod
    def _gpa(lines):
        done = [line for line in lines if line["status"] == "ok"]
        hours = sum(line["credit_hours"] for line in done)
        if not hours:
            return None
        return round(sum(line["points"] * line["credit_hours"] for line in done) / hours, 2)

    def _student_no(self, student):
        try:
            return self.keys.decrypt(student["student_no_enc"], f"student_no:{student['id']}")
        except TamperedError:
            return "TAMPERED"

    def _refuse_if_signed(self, student):
        if self.db.sheet(student["id"]):
            raise RequestError("This student's results are signed and final."
                               " The admin must reopen them first.")

    # ------------------------------------------- actions for every role

    def logout(self, session, user, request):
        self.db.audit(user["username"], "logout")
        session.clear()

    def change_password(self, session, user, request):
        if not security.verify_password(
                password_field(request, "old_password"), user["password_hash"]):
            raise RequestError("The current password is wrong.")
        new_hash = self._new_password_hash(request)
        self.db.set_password(user["id"], new_hash)
        session.password_hash = new_hash
        self.db.audit(user["username"], "change_password", user["username"])

    @staticmethod
    def _new_password_hash(request):
        password = password_field(request, "password")
        problem = security.check_password_policy(password)
        if problem:
            raise RequestError(problem)
        return security.hash_password(password)

    def list_courses(self, session, user, request):
        rows = {
            "student": self.db.courses_of_student,
            "teacher": self.db.courses_of_teacher,
            "admin": lambda _id: self.db.courses(),
        }[user["role"]](user["id"])
        return {"courses": [
            {"course": r["code"], "title": r["title"], "credit_hours": r["credit_hours"],
             "teacher": r["teacher"]} for r in rows]}

    # ------------------------------------------------ student and admin

    def view_results(self, session, user, request):
        student = self._own_or_admin_student(user, request)
        lines = [self._result_line(user["username"], student, course)
                 for course in self.db.courses_of_student(student["id"])]
        self.db.audit(user["username"], "view_results", student["username"])
        return {"student": student["username"], "full_name": student["full_name"],
                "student_no": self._student_no(student), "results": lines,
                "gpa": self._gpa(lines), "signed": self.db.sheet(student["id"]) is not None}

    def get_sheet(self, session, user, request):
        student = self._own_or_admin_student(user, request)
        row = self.db.sheet(student["id"])
        if not row:
            raise RequestError("There is no signed result sheet yet.")
        try:
            sheet = self.keys.decrypt(row["sheet_enc"], f"sheet:{student['id']}")
        except TamperedError:
            raise RequestError("The stored result sheet has been TAMPERED with.") from None
        if not security.verify_sheet(sheet, self.keys.public_key):
            raise RequestError("The stored result sheet has been TAMPERED with.")
        self.db.audit(user["username"], "get_sheet", student["username"])
        return {"sheet": sheet}

    # ---------------------------------------------------------- teacher

    def course_results(self, session, user, request):
        course = self._own_course(user, request)
        rows = []
        for student in self.db.students_in_course(course["id"]):
            line = self._result_line(user["username"], student, course)
            rows.append({"student": student["username"], "full_name": student["full_name"], **line})
        self.db.audit(user["username"], "course_results", course["code"])
        return {"course": course["code"], "results": rows}

    def enter_marks(self, session, user, request):
        course = self._own_course(user, request)
        student = self._student(text_field(request, "student"))
        if not self.db.is_enrolled(student["id"], course["id"]):
            raise RequestError("The student is not enrolled in this course.")
        self._refuse_if_signed(student)
        marks = {}
        for part, limit in MARK_LIMITS.items():
            value = request.get(part)
            # The range check also refuses NaN and infinity.
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not 0 <= value <= limit):
                raise RequestError(f"'{part}' must be a number from 0 to {limit}.")
            marks[part] = int(value) if value == int(value) else round(value, 2)

        old_row = self.db.result(student["id"], course["id"])
        old, reason = None, "First entry"
        if old_row:
            reason = text_field(request, "reason", 200)
            try:
                old = self._read_marks(old_row)
            except TamperedError:
                old = "TAMPERED"

        now = utc_now()
        blob = self.keys.encrypt(marks, f"marks:{student['id']}:{course['id']}")
        self.db.save_result(
            student["id"], course["id"], blob, user["id"], now,
            self.keys.row_hash(student["id"], course["id"], blob, user["id"], now))
        self.db.add_grade_change(
            student["id"], course["id"],
            self.keys.encrypt({"old": old, "new": marks, "reason": reason},
                              f"change:{student['id']}:{course['id']}"),
            user["id"], now)
        # The audit log is readable in the database file, so it holds no marks.
        self.db.audit(user["username"], "enter_marks",
                      f"{student['username']}/{course['code']}", "OK",
                      "changed" if old_row else "first entry")
        return {"result": self._result_line(user["username"], student, course)}

    def grade_changes(self, session, user, request):
        course = (self._course(request) if user["role"] == "admin"
                  else self._own_course(user, request))
        changes = []
        for row in self.db.grade_changes(course["id"]):
            entry = {"when": row["changed_at"], "student": row["student"],
                     "changed_by": row["teacher"]}
            try:
                change = self.keys.decrypt(
                    row["change_enc"], f"change:{row['student_id']}:{row['course_id']}")
                entry |= {"old": self._total_text(change["old"]),
                          "new": self._total_text(change["new"]), "reason": change["reason"]}
            except TamperedError:
                entry |= {"old": "TAMPERED", "new": "TAMPERED", "reason": "TAMPERED"}
            changes.append(entry)
        self.db.audit(user["username"], "grade_changes", course["code"])
        return {"changes": changes}

    @staticmethod
    def _total_text(marks):
        if isinstance(marks, dict):
            return str(round(sum(marks.values()), 2))
        return marks or "-"

    # ------------------------------------------------------------ admin

    def list_users(self, session, user, request):
        now = self.clock()
        return {"users": [
            {"username": u["username"], "full_name": u["full_name"], "role": u["role"],
             "student_no": self._student_no(u) if u["role"] == "student" else "",
             "status": ("disabled" if not u["active"]
                        else "locked" if u["locked_until"] > now else "active")}
            for u in self.db.users()]}

    def create_user(self, session, user, request):
        username = text_field(request, "username").lower()
        if not re.fullmatch(r"[a-z][a-z0-9_.]{2,31}", username):
            raise RequestError("Usernames have 3-32 letters, digits, dots or underscores.")
        role = text_field(request, "role").lower()
        if role not in ("student", "teacher", "admin"):
            raise RequestError("The role must be student, teacher or admin.")
        full_name = text_field(request, "full_name")
        student_no = text_field(request, "student_no", 30) if role == "student" else None
        if student_no and student_no in [
                self._student_no(u) for u in self.db.users() if u["role"] == "student"]:
            raise RequestError("This student ID number is already in use.")
        password_hash = self._new_password_hash(request)
        try:
            user_id = self.db.add_user(username, full_name, role, password_hash)
        except sqlite3.IntegrityError:
            raise RequestError("This username is already taken.") from None
        if student_no:
            self.db.set_student_no(
                user_id, self.keys.encrypt(student_no, f"student_no:{user_id}"))
        self.db.audit(user["username"], "create_user", username, "OK", role)

    def _any_user(self, request):
        found = self.db.user_by_name(text_field(request, "username"))
        if not found:
            raise RequestError("No such user.")
        return found

    def set_active(self, session, user, request):
        other = self._any_user(request)
        active = request.get("active")
        if not isinstance(active, bool):
            raise RequestError("'active' must be true or false.")
        if other["id"] == user["id"]:
            raise RequestError("You cannot disable your own account.")
        self.db.set_active(other["id"], active)
        self.db.audit(user["username"], "enable_user" if active else "disable_user",
                      other["username"])

    def unlock_user(self, session, user, request):
        other = self._any_user(request)
        self.db.set_login_state(other["id"], 0, 0, 0)
        self.db.audit(user["username"], "unlock_user", other["username"])

    def reset_password(self, session, user, request):
        other = self._any_user(request)
        if other["id"] == user["id"]:
            raise RequestError("Use 'Change my password' for your own account.")
        self.db.set_password(other["id"], self._new_password_hash(request))
        self.db.delete_otp(other["id"])
        self.db.audit(user["username"], "reset_password", other["username"])

    def create_course(self, session, user, request):
        code = text_field(request, "course").upper()
        if not re.fullmatch(r"[A-Z0-9-]{2,20}", code):
            raise RequestError("Course codes have 2-20 letters, digits or dashes.")
        title = text_field(request, "title")
        hours = request.get("credit_hours")
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 6:
            raise RequestError("Credit hours must be a whole number from 1 to 6.")
        teacher = self.db.user_by_name(text_field(request, "teacher"))
        if not teacher or teacher["role"] != "teacher":
            raise RequestError("No such teacher.")
        try:
            self.db.add_course(code, title, hours, teacher["id"])
        except sqlite3.IntegrityError:
            raise RequestError("This course code already exists.") from None
        self.db.audit(user["username"], "create_course", code, "OK", teacher["username"])

    def enrol_student(self, session, user, request):
        student = self._student(text_field(request, "student"))
        course = self._course(request)
        self._refuse_if_signed(student)
        try:
            self.db.enrol(student["id"], course["id"])
        except sqlite3.IntegrityError:
            raise RequestError("The student is already enrolled.") from None
        self.db.audit(user["username"], "enrol_student", f"{student['username']}/{course['code']}")

    def sign_sheet(self, session, user, request):
        """Approve a student's results and sign them with the RSA private key."""
        student = self._student(text_field(request, "student"))
        self._refuse_if_signed(student)
        lines = [self._result_line(user["username"], student, course)
                 for course in self.db.courses_of_student(student["id"])]
        if not lines:
            raise RequestError("The student is not enrolled in any course.")
        for status, message in (("TAMPERED", "Refused: TAMPERED marks in "),
                                ("pending", "Refused: marks are missing in ")):
            bad = [line["course"] for line in lines if line["status"] == status]
            if bad:
                raise RequestError(message + ", ".join(bad) + ".")
        student_no = self._student_no(student)
        if student_no == "TAMPERED":
            raise RequestError("Refused: the student ID number has been TAMPERED with.")
        now = utc_now()
        sheet = self.keys.sign_sheet({
            "sheet_id": str(uuid.uuid4()), "student": student["username"],
            "full_name": student["full_name"], "student_no": student_no,
            "results": [{k: v for k, v in line.items() if k != "status"} for line in lines],
            "gpa": self._gpa(lines), "signed_by": user["username"], "signed_at": now})
        self.db.save_sheet(student["id"], self.keys.encrypt(sheet, f"sheet:{student['id']}"),
                           user["id"], now)
        self.db.audit(user["username"], "sign_sheet", student["username"], "OK",
                      sheet["payload"]["sheet_id"])
        return {"sheet": sheet}

    def reopen_sheet(self, session, user, request):
        student = self._student(text_field(request, "student"))
        reason = text_field(request, "reason", 200)
        if not self.db.sheet(student["id"]):
            raise RequestError("There is no signed result sheet to reopen.")
        self.db.delete_sheet(student["id"])
        self.db.audit(user["username"], "reopen_sheet", student["username"], "OK", reason)

    def integrity_scan(self, session, user, request):
        rows = self.db.results()
        tampered = []
        for row in rows:
            try:
                self._read_marks(row)
            except TamperedError:
                tampered.append(f"{row['username']}/{row['code']}")
        self.db.audit(user["username"], "integrity_scan", "all results",
                      "TAMPERED" if tampered else "OK", ", ".join(tampered))
        return {"checked": len(rows), "tampered": tampered}

    def audit_log(self, session, user, request):
        limit = request.get("limit", 50)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise RequestError("'limit' must be a whole number from 1 to 500.")
        self.db.audit(user["username"], "view_audit_log")
        return {"entries": [dict(row) for row in self.db.audit_entries(limit)]}


# Role-based access control: anything not listed here is refused.
EVERYONE = ("student", "teacher", "admin")
PERMISSIONS = {
    "logout":          (EVERYONE, Service.logout),
    "change_password": (EVERYONE, Service.change_password),
    "list_courses":    (EVERYONE, Service.list_courses),
    "view_results":    (("student", "admin"), Service.view_results),
    "get_sheet":       (("student", "admin"), Service.get_sheet),
    "course_results":  (("teacher",), Service.course_results),
    "enter_marks":     (("teacher",), Service.enter_marks),
    "grade_changes":   (("teacher", "admin"), Service.grade_changes),
    "list_users":      (("admin",), Service.list_users),
    "create_user":     (("admin",), Service.create_user),
    "set_active":      (("admin",), Service.set_active),
    "unlock_user":     (("admin",), Service.unlock_user),
    "reset_password":  (("admin",), Service.reset_password),
    "create_course":   (("admin",), Service.create_course),
    "enrol_student":   (("admin",), Service.enrol_student),
    "sign_sheet":      (("admin",), Service.sign_sheet),
    "reopen_sheet":    (("admin",), Service.reopen_sheet),
    "integrity_scan":  (("admin",), Service.integrity_scan),
    "audit_log":       (("admin",), Service.audit_log),
}


# ----------------------------------------------------------------- sockets

class ResultServer:
    """Accepts connections and passes each request line to the Service."""

    def __init__(self, service, host, port, tls_context=None, lab=None):
        self.service = service
        self.tls_context = tls_context
        self.lab = lab  # the weak v1 functions; only ever set by --lab-v1
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._listener = listen(host, port)
        self.port = self._listener.getsockname()[1]

    def start(self):
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self):
        close_listener(self._listener)

    def _accept_loop(self):
        while True:
            try:
                conn, address = self._listener.accept()
            except OSError:
                return  # stopped
            if not self._slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._serve, args=(conn, address), daemon=True).start()

    def _serve(self, conn, address):
        try:
            conn.settimeout(10)
            if self.tls_context:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            self._talk(conn, Session(address[0]))
        except OSError:
            pass  # dropped connection, failed TLS handshake or timeout
        finally:
            conn.close()
            self._slots.release()

    def _talk(self, conn, session):
        login_deadline = time.monotonic() + LOGIN_TIMEOUT
        with conn.makefile("rb") as reader:
            while True:
                if session.authenticated:
                    conn.settimeout(IDLE_TIMEOUT)
                    login_deadline = time.monotonic() + LOGIN_TIMEOUT
                else:
                    conn.settimeout(max(0.1, login_deadline - time.monotonic()))
                line = reader.readline(MAX_REQUEST_BYTES + 1)
                if not line:
                    return
                if len(line) > MAX_REQUEST_BYTES:
                    self._send(conn, {"ok": False, "error": "Request too large."})
                    return
                try:
                    request = json.loads(line)
                except (ValueError, RecursionError):
                    request = None
                if self.lab and isinstance(request, dict) and request.get("action") in self.lab:
                    response = self.lab[request["action"]](request)
                else:
                    response = self.service.handle(session, request)
                self._send(conn, response)

    @staticmethod
    def _send(conn, response):
        conn.sendall(json.dumps(response).encode() + b"\n")


def listen(host, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: nobody can share our port
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(20)
    except OSError:
        listener.close()
        raise
    return listener


def close_listener(listener):
    try:
        listener.shutdown(socket.SHUT_RDWR)  # wakes a blocked accept() on Linux
    except OSError:
        pass
    listener.close()


class BannerPort:
    """An unneeded open port for the 'before' Nmap scan: greets and hangs up."""

    def __init__(self, host, port, banner):
        self._listener = listen(host, port)
        self._banner = banner
        self.port = self._listener.getsockname()[1]

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        close_listener(self._listener)

    def _loop(self):
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(2)
                    conn.sendall(self._banner)
                except OSError:
                    pass


def build_servers(service, data_dir, host, port, lab_v1=False):
    if not lab_v1:
        tls = security.server_tls_context(Path(data_dir) / "keys")
        return [ResultServer(service, host, port, tls)]
    import sql_injection_lab
    servers = []
    try:
        servers.append(ResultServer(service, host, port, lab=sql_injection_lab.network_actions()))
        for extra, banner in UNNEEDED_PORTS.items():
            servers.append(BannerPort(host, extra, banner))
    except OSError:
        for server in servers:
            server.stop()
        raise
    return servers


def is_lab_address(host):
    try:
        address = ipaddress.ip_address("127.0.0.1" if host == "localhost" else host)
    except ValueError:
        return False
    return address.is_private and not address.is_unspecified


def main():
    parser = argparse.ArgumentParser(description="Secure Student Result System server")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on")
    parser.add_argument("--port", type=int, help=f"default {TLS_PORT}, or {PLAIN_PORT} with --lab-v1")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA, help="data folder")
    parser.add_argument("--lab-v1", action="store_true",
                        help="INSECURE: no TLS, unneeded ports, injectable v1 search")
    args = parser.parse_args()

    if not (args.data / "results.db").exists():
        sys.exit("No database found. Run 'python init_system.py' first.")
    if args.lab_v1 and not is_lab_address(args.host):
        sys.exit("--lab-v1 only runs on a loopback or private lab address.")
    port = args.port or (PLAIN_PORT if args.lab_v1 else TLS_PORT)
    try:
        service = Service(args.data)
        servers = build_servers(service, args.data, args.host, port, args.lab_v1)
    except (OSError, ValueError, TypeError) as exc:
        sys.exit(f"The server could not start: {exc}")
    for server in servers:
        server.start()
    if args.lab_v1:
        print("*** INSECURE LAB MODE - no encryption, injectable v1 search ***")
        print(f"Unneeded ports open: {', '.join(map(str, UNNEEDED_PORTS))}")
    print(f"Listening on {args.host}:{port} ({'plain TCP' if args.lab_v1 else 'TLS'})."
          " Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Server stopped.")
    finally:
        for server in servers:
            server.stop()
        service.close()


if __name__ == "__main__":
    main()
