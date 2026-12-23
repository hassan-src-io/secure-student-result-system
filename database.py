"""SQLite access. Every query here is parameterised: values only ever travel
through `?` placeholders and are never joined into the SQL text.

The deliberately weak queries for the SQL injection topic are kept apart, in
sql_injection_lab.py, and use their own throw-away database.
"""

import datetime as dt
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE,
    full_name      TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('student', 'teacher', 'admin')),
    password_hash  TEXT NOT NULL,
    student_no_enc BLOB,
    active         INTEGER NOT NULL DEFAULT 1,
    login_failures INTEGER NOT NULL DEFAULT 0,
    otp_failures   INTEGER NOT NULL DEFAULT 0,
    locked_until   REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS courses (
    id           INTEGER PRIMARY KEY,
    code         TEXT NOT NULL UNIQUE,
    title        TEXT NOT NULL,
    credit_hours INTEGER NOT NULL CHECK (credit_hours BETWEEN 1 AND 6),
    teacher_id   INTEGER NOT NULL REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS enrolments (
    student_id INTEGER NOT NULL REFERENCES users(id),
    course_id  INTEGER NOT NULL REFERENCES courses(id),
    PRIMARY KEY (student_id, course_id)
);
CREATE TABLE IF NOT EXISTS results (
    student_id INTEGER NOT NULL,
    course_id  INTEGER NOT NULL,
    marks_enc  BLOB NOT NULL,
    updated_by INTEGER NOT NULL REFERENCES users(id),
    updated_at TEXT NOT NULL,
    row_hash   TEXT NOT NULL,
    PRIMARY KEY (student_id, course_id),
    FOREIGN KEY (student_id, course_id) REFERENCES enrolments(student_id, course_id)
);
CREATE TABLE IF NOT EXISTS grade_changes (
    id         INTEGER PRIMARY KEY,
    student_id INTEGER NOT NULL REFERENCES users(id),
    course_id  INTEGER NOT NULL REFERENCES courses(id),
    change_enc BLOB NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    changed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS result_sheets (
    student_id INTEGER PRIMARY KEY REFERENCES users(id),
    sheet_enc  BLOB NOT NULL,
    signed_by  INTEGER NOT NULL REFERENCES users(id),
    signed_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS otp_codes (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id),
    code_hash  TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    user      TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT NOT NULL,
    outcome   TEXT NOT NULL,
    detail    TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Database:
    """One connection shared by the server threads, guarded by a lock."""

    def __init__(self, path):
        self._lock = threading.RLock()
        self._depth = 0
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)

    def close(self):
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self):
        """All-or-nothing block; nested blocks join the outer one."""
        with self._lock:
            if self._depth == 0:
                self._conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self._conn.execute("ROLLBACK")
                raise
            self._depth -= 1
            if self._depth == 0:
                self._conn.execute("COMMIT")

    def _run(self, sql, params=()):
        with self._lock:
            return self._conn.execute(sql, params)

    def _one(self, sql, params=()):
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def _all(self, sql, params=()):
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    # ------------------------------------------------------------- users

    def add_user(self, username, full_name, role, password_hash):
        return self._run(
            "INSERT INTO users (username, full_name, role, password_hash) VALUES (?, ?, ?, ?)",
            (username, full_name, role, password_hash)).lastrowid

    def set_student_no(self, user_id, student_no_enc):
        self._run("UPDATE users SET student_no_enc = ? WHERE id = ?", (student_no_enc, user_id))

    def user_by_name(self, username):
        return self._one("SELECT * FROM users WHERE username = ?", (username,))

    def user_by_id(self, user_id):
        return self._one("SELECT * FROM users WHERE id = ?", (user_id,))

    def users(self):
        return self._all("SELECT * FROM users ORDER BY role, username")

    def set_password(self, user_id, password_hash):
        self._run("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))

    def set_active(self, user_id, active):
        self._run("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))

    def set_login_state(self, user_id, login_failures, otp_failures, locked_until):
        self._run(
            "UPDATE users SET login_failures = ?, otp_failures = ?, locked_until = ? WHERE id = ?",
            (login_failures, otp_failures, locked_until, user_id))

    # --------------------------------------------------------------- OTP

    def save_otp(self, user_id, code_hash, expires_at):
        """A new code replaces, and so cancels, any earlier one."""
        self._run(
            "INSERT OR REPLACE INTO otp_codes (user_id, code_hash, expires_at) VALUES (?, ?, ?)",
            (user_id, code_hash, expires_at))

    def otp(self, user_id):
        return self._one("SELECT * FROM otp_codes WHERE user_id = ?", (user_id,))

    def delete_otp(self, user_id):
        self._run("DELETE FROM otp_codes WHERE user_id = ?", (user_id,))

    # ------------------------------------------------ courses, enrolment

    def add_course(self, code, title, credit_hours, teacher_id):
        return self._run(
            "INSERT INTO courses (code, title, credit_hours, teacher_id) VALUES (?, ?, ?, ?)",
            (code, title, credit_hours, teacher_id)).lastrowid

    def course_by_code(self, code):
        return self._one("SELECT * FROM courses WHERE code = ?", (code,))

    def courses(self):
        return self._all(
            "SELECT c.*, u.full_name AS teacher FROM courses c"
            " JOIN users u ON u.id = c.teacher_id ORDER BY c.code")

    def courses_of_teacher(self, teacher_id):
        return self._all(
            "SELECT c.*, u.full_name AS teacher FROM courses c"
            " JOIN users u ON u.id = c.teacher_id WHERE c.teacher_id = ? ORDER BY c.code",
            (teacher_id,))

    def courses_of_student(self, student_id):
        return self._all(
            "SELECT c.*, u.full_name AS teacher FROM courses c"
            " JOIN users u ON u.id = c.teacher_id"
            " JOIN enrolments e ON e.course_id = c.id"
            " WHERE e.student_id = ? ORDER BY c.code", (student_id,))

    def enrol(self, student_id, course_id):
        self._run("INSERT INTO enrolments (student_id, course_id) VALUES (?, ?)",
                  (student_id, course_id))

    def is_enrolled(self, student_id, course_id):
        return self._one("SELECT 1 FROM enrolments WHERE student_id = ? AND course_id = ?",
                         (student_id, course_id)) is not None

    def students_in_course(self, course_id):
        return self._all(
            "SELECT u.* FROM users u JOIN enrolments e ON e.student_id = u.id"
            " WHERE e.course_id = ? ORDER BY u.username", (course_id,))

    # ----------------------------------------------------------- results

    def result(self, student_id, course_id):
        return self._one("SELECT * FROM results WHERE student_id = ? AND course_id = ?",
                         (student_id, course_id))

    def save_result(self, student_id, course_id, marks_enc, updated_by, updated_at, row_hash):
        self._run(
            "INSERT OR REPLACE INTO results"
            " (student_id, course_id, marks_enc, updated_by, updated_at, row_hash)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (student_id, course_id, marks_enc, updated_by, updated_at, row_hash))

    def results(self):
        return self._all(
            "SELECT r.*, u.username, c.code FROM results r"
            " JOIN users u ON u.id = r.student_id JOIN courses c ON c.id = r.course_id"
            " ORDER BY u.username, c.code")

    def add_grade_change(self, student_id, course_id, change_enc, changed_by, changed_at):
        self._run(
            "INSERT INTO grade_changes"
            " (student_id, course_id, change_enc, changed_by, changed_at) VALUES (?, ?, ?, ?, ?)",
            (student_id, course_id, change_enc, changed_by, changed_at))

    def grade_changes(self, course_id):
        return self._all(
            "SELECT g.*, s.username AS student, t.username AS teacher FROM grade_changes g"
            " JOIN users s ON s.id = g.student_id JOIN users t ON t.id = g.changed_by"
            " WHERE g.course_id = ? ORDER BY g.id", (course_id,))

    # ----------------------------------------------------- result sheets

    def save_sheet(self, student_id, sheet_enc, signed_by, signed_at):
        self._run(
            "INSERT INTO result_sheets (student_id, sheet_enc, signed_by, signed_at)"
            " VALUES (?, ?, ?, ?)", (student_id, sheet_enc, signed_by, signed_at))

    def sheet(self, student_id):
        return self._one("SELECT * FROM result_sheets WHERE student_id = ?", (student_id,))

    def delete_sheet(self, student_id):
        self._run("DELETE FROM result_sheets WHERE student_id = ?", (student_id,))

    # --------------------------------------------------------- audit log

    def audit(self, user, action, target="", outcome="OK", detail=""):
        self._run(
            "INSERT INTO audit_log (timestamp, user, action, target, outcome, detail)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (utc_now(), user, action, target, outcome, detail))

    def audit_entries(self, limit):
        return self._all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
