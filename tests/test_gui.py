"""Goes through the whole demonstration by pressing the real buttons."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

import helpers  # noqa: F401  (sets the import path and fast bcrypt)
import gui


class GuiTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        data = self.folder / "data"
        try:
            self.server = gui.ServerWindow(data, 0)
        except tk.TclError as exc:
            self.skipTest(f"no display: {exc}")
        self.phone = gui.PhoneWindow(data)
        self.client = gui.ClientWindow(data, 0, sheet_folder=self.folder)
        self.windows = [self.server, self.phone, self.client]
        for window in self.windows:
            window.root.withdraw()
        self.addCleanup(self.close)
        self.start()

    def close(self):
        self.client.disconnect()
        self.server.close()
        self.phone.close()
        self.client.close()

    def wait(self, condition, seconds=30):
        end = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), end, "timed out")
            for window in self.windows:
                window.root.update()
            time.sleep(0.01)

    def start(self):
        self.server.toggle.invoke()
        self.wait(lambda: self.server.server or "could not start" in self.log())
        self.assertIsNotNone(self.server.server, self.log())
        self.client.port = self.server.server.port

    def log(self):
        return self.server.log.get("1.0", "end")

    def texts(self, widget=None):
        widget = widget or self.client.tab
        found = [widget["text"]] if isinstance(widget, tk.Label) else []
        for child in widget.winfo_children():
            found += self.texts(child)
        return found

    def submit(self):
        page = self.client.tab.winfo_children()[0]
        self.client.submit.invoke()
        self.wait(lambda: not page.winfo_exists())

    def password_step(self, username):
        self.client._fill(gui.ACCOUNTS.index(username))
        self.submit()

    def login(self, username):
        self.phone.code = None
        self.password_step(username)
        if self.client.panel is None:
            self.wait(lambda: self.phone.code)
            self.client.code.insert(0, f"{self.phone.code[:3]} {self.phone.code[3:]}")
            self.submit()
        self.assertIsNotNone(self.client.panel, self.texts())

    def press(self, panel, name, **values):
        button = next(b for b, item in panel.buttons.items() if item.label == name)
        button.invoke()
        for key, value in values.items():
            panel.entries[key].delete(0, "end")
            panel.entries[key].insert(0, value)
        panel.run_button.invoke()
        self.wait(lambda: not panel.busy)
        return panel.result

    def do(self, name, **values):
        return self.press(self.client.panel, name, **values)

    def attack(self, name, **values):
        return self.press(self.client.attacker, name, **values)

    def test_whole_demonstration(self):
        # Part 1: hashing and AES
        stolen = self.attack("Steal the database")
        self.assertIn("$2b$", stolen.log)
        self.login("s.ahmed")
        result = self.do("My results")
        self.assertEqual((result.kind, result.rows[0]["total"]), ("ok", 83))
        self.assertEqual(self.do("My results", student="s.noor").kind, "refused")
        self.wait(lambda: "✗ 4 Ownership" in self.log())
        self.assertEqual(self.do("Try an admin action").kind, "refused")
        self.wait(lambda: "✗ 3 Role" in self.log())
        self.client.log_out()

        # Part 2: MFA and RBAC
        self.password_step("t.ali")
        for _ in range(3):
            self.assertIsNone(self.client.panel)
            self.client.code.insert(0, "wrong")
            self.submit()
        self.assertIn("locked", " ".join(self.texts()))
        self.login("t.khan")
        self.assertIn("not one of your courses", self.do("Enter marks", course="MT-201").message)
        self.assertIn("total 84, grade A-", self.do("Enter marks").message)
        self.assertIn("must be a number", self.press_bad_number())
        self.assertEqual(self.do("Grade change log").rows[-1]["reason"], "Recount")
        self.client.log_out()

        # Part 3: RSA and tampering
        self.assertEqual(self.attack("Forge a result sheet").kind, "refused")
        self.login("admin")
        self.assertIn("Saved as result_sheet_s.ahmed.json", self.do("Sign results").message)
        self.assertEqual(self.do("Unlock a user").kind, "ok")
        forged = self.attack("Forge a result sheet")
        self.assertEqual([r["signature"] for r in forged.rows], ["VALID", "INVALID"])
        self.assertIn("No tampering", self.do("Integrity check").message)
        self.assertEqual(self.attack("Change a mark secretly").kind, "warning")
        self.assertIn("TAMPERED: s.raza/CS-301", self.do("Integrity check").message)
        self.wait(lambda: "TAMPERING FOUND" in self.log())

        # Part 4: SQL injection and audit log
        leak = self.attack("SQL injection: search")
        self.assertEqual(leak.kind, "warning")
        self.assertIn("(no rows)", leak.log)
        self.assertEqual(self.attack("SQL injection: search", text="s.ahmed").kind, "ok")
        self.assertIn("SQL error", self.attack("SQL injection: search", text="'").log)
        self.assertIn("attack failed", self.attack("SQL injection: login").message)
        outcomes = {r["outcome"] for r in self.do("Audit log").rows}
        self.assertLessEqual({"OK", "FAILED", "DENIED", "TAMPERED"}, outcomes)

        # Secrets never appear in the server window.
        for user in gui.DEMO_USERS:
            self.assertNotIn(user[3], self.log())
        self.assertNotIn(self.phone.code, self.log())

    def press_bad_number(self):
        return self.do("Enter marks", final="abc").message

    def test_every_menu_button_works(self):
        extra = {"Create user": {"username": "s.new", "full_name": "New Student",
                                 "student_no": "STU-1", "password": "a long password"},
                 "Create course": {"course": "CS-9", "title": "Test"},
                 "Enrol student": {"student": "s.new", "course": "CS-9"},
                 "Reset a password": {"password": "a long password"},
                 "Enable / disable user": {"state": "enabled"}}
        self.login("admin")
        for item in list(self.client.panel.buttons.values()):
            if item.label != "Change my password":
                result = self.do(item.label, **extra.get(item.label, {}))
                self.assertEqual(result.kind, "ok", (item.label, result.message))
        self.assertEqual(self.do("Student results").kind, "ok")

    def test_stopped_server_and_reset_are_explained(self):
        self.login("s.ahmed")
        self.server.toggle.invoke()
        page = self.client.tab.winfo_children()[0]
        self.client.panel.run_button.invoke()
        self.wait(lambda: not page.winfo_exists())
        self.assertIn("No connection", " ".join(self.texts()))
        self.password_step("s.ahmed")
        self.assertIn("Start server", " ".join(self.texts()))
        with mock.patch.object(gui.messagebox, "askyesno", return_value=False):
            self.server.reset_button.invoke()
        old = (self.folder / "data" / "keys" / "tls_cert.pem").read_bytes()
        with mock.patch.object(gui.messagebox, "askyesno", return_value=True):
            self.server.reset_button.invoke()
        self.wait(lambda: "Fresh demo data" in self.log())
        self.assertNotEqual(old, (self.folder / "data" / "keys" / "tls_cert.pem").read_bytes())
        self.start()
        self.login("t.khan")

    def test_reset_refuses_a_folder_with_other_files(self):
        folder = self.folder / "other"
        folder.mkdir()
        (folder / "thesis.docx").write_text("mine")
        with self.assertRaises(RuntimeError):
            gui.fresh_data(folder)
        self.assertTrue((folder / "thesis.docx").exists())


if __name__ == "__main__":
    unittest.main()
