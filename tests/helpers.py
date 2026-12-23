"""Shared set-up: a fresh copy of the demo system for every test."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import security  # noqa: E402

PRODUCTION_BCRYPT_ROUNDS = security.BCRYPT_ROUNDS
security.BCRYPT_ROUNDS = 4  # keeps the tests fast; the real value is checked in a test

from init_system import DEMO_USERS, initialise  # noqa: E402
from server import Service, Session  # noqa: E402

PASSWORDS = {user[0]: user[3] for user in DEMO_USERS}


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


class SystemTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._temp.cleanup)
        cls._template = Path(cls._temp.name) / "template"
        initialise(cls._template)

    def setUp(self):
        self.data = Path(self._temp.name) / self.id().rsplit(".", 1)[-1]
        shutil.copytree(self._template, self.data)
        self.clock = Clock()
        self.service = Service(self.data, clock=self.clock)
        self.addCleanup(self.service.close)

    def last_otp(self):
        line = (self.data / "otp_outbox.txt").read_text(encoding="utf-8").splitlines()[-1]
        return line.split("your code is ")[1][:6]

    def wrong_otp(self):
        return "000000" if self.last_otp() != "000000" else "111111"

    def password_step(self, username, password=None):
        session = Session()
        reply = self.service.handle(session, {
            "action": "login", "username": username,
            "password": password or PASSWORDS[username]})
        return session, reply

    def login(self, username):
        session, reply = self.password_step(username)
        self.assertTrue(reply["ok"], reply)
        if reply.get("otp_required"):
            reply = self.service.handle(session, {"action": "otp", "code": self.last_otp()})
            self.assertTrue(reply["ok"], reply)
        return lambda action, **fields: self.service.handle(session, {"action": action, **fields})

    def sql(self, statement, params=()):
        """Edit the database file directly, as an attacker with file access."""
        import sqlite3
        conn = sqlite3.connect(self.data / "results.db")
        try:
            with conn:
                return conn.execute(statement, params).fetchall()
        finally:
            conn.close()

    def refused(self, reply, text):
        self.assertFalse(reply["ok"], reply)
        self.assertIn(text, reply["error"])
