import unittest

from helpers import PASSWORDS, PRODUCTION_BCRYPT_ROUNDS, SystemTest


class LoginTest(SystemTest):
    def test_passwords_are_stored_as_salted_bcrypt_hashes(self):
        self.assertGreaterEqual(PRODUCTION_BCRYPT_ROUNDS, 12)
        hashes = [row[0] for row in self.sql("SELECT password_hash FROM users")]
        self.assertTrue(all(h.startswith("$2b$") for h in hashes))
        raw = (self.data / "results.db").read_bytes()
        for password in PASSWORDS.values():
            self.assertNotIn(password.encode(), raw)
        admin = self.login("admin")
        for name in ("s.one", "s.two"):
            self.assertTrue(admin("create_user", username=name, full_name=name, role="teacher",
                                  password="the same password")["ok"])
        rows = self.sql("SELECT password_hash FROM users WHERE username IN ('s.one', 's.two')")
        self.assertNotEqual(rows[0], rows[1])

    def test_student_needs_password_only(self):
        self.assertTrue(self.login("s.ahmed")("view_results")["ok"])

    def test_wrong_password_and_unknown_user_look_the_same(self):
        wrong = self.password_step("s.ahmed", "wrong")[1]
        unknown = self.password_step("nobody", "wrong")[1]
        self.assertFalse(wrong["ok"])
        self.assertEqual(wrong, unknown)

    def test_account_locks_after_five_wrong_passwords(self):
        for _ in range(5):
            self.password_step("s.ahmed", "wrong")
        self.assertFalse(self.password_step("s.ahmed")[1]["ok"])
        self.clock.now += 301
        self.assertTrue(self.password_step("s.ahmed")[1]["ok"])

    def test_password_alone_gives_staff_no_access(self):
        for name, action in (("t.khan", "list_courses"), ("admin", "list_users")):
            session, reply = self.password_step(name)
            self.assertTrue(reply["otp_required"])
            self.refused(self.service.handle(session, {"action": action}), "log in")

    def test_otp_is_stored_hashed_and_kept_out_of_replies_and_log(self):
        _, reply = self.password_step("t.khan")
        code = self.last_otp()
        self.assertRegex(code, r"^\d{6}$")
        self.assertNotIn(code, str(reply))
        self.assertNotEqual(self.sql("SELECT code_hash FROM otp_codes")[0][0], code)
        details = self.sql("SELECT target, detail FROM audit_log")
        self.assertFalse(any(code in cell for row in details for cell in row))

    def test_otp_expires_after_three_minutes(self):
        for wait, works in ((179, True), (180, False)):
            session, _ = self.password_step("t.khan")
            self.clock.now += wait
            reply = self.service.handle(session, {"action": "otp", "code": self.last_otp()})
            self.assertEqual(reply["ok"], works, reply)
        self.assertIn("expired", reply["error"])

    def test_otp_works_once_and_a_new_code_cancels_the_old(self):
        first, _ = self.password_step("t.khan")
        old = self.last_otp()
        second, _ = self.password_step("t.khan")
        new = self.last_otp()
        if old != new:
            self.assertFalse(self.service.handle(first, {"action": "otp", "code": old})["ok"])
        self.assertTrue(self.service.handle(second, {"action": "otp", "code": new})["ok"])
        self.assertFalse(self.service.handle(first, {"action": "otp", "code": new})["ok"])

    def test_three_wrong_codes_lock_the_account(self):
        session, _ = self.password_step("t.khan")
        for _ in range(3):
            reply = self.service.handle(session, {"action": "otp", "code": self.wrong_otp()})
        self.refused(reply, "locked")
        self.assertFalse(self.service.handle(
            session, {"action": "otp", "code": self.last_otp()})["ok"])
        self.assertFalse(self.password_step("t.khan")[1]["ok"])

    def test_logging_in_again_gives_no_extra_otp_tries(self):
        for _ in range(3):
            session, reply = self.password_step("t.khan")
            self.assertTrue(reply["ok"])
            self.service.handle(session, {"action": "otp", "code": self.wrong_otp()})
        self.assertFalse(self.password_step("t.khan")[1]["ok"])

    def test_disabling_and_password_reset_end_open_sessions(self):
        admin = self.login("admin")
        student, teacher = self.login("s.ahmed"), self.login("t.khan")
        self.assertTrue(admin("set_active", username="s.ahmed", active=False)["ok"])
        self.refused(student("view_results"), "session has ended")
        self.assertTrue(admin("reset_password", username="t.khan", password="brand new secret")["ok"])
        self.refused(teacher("list_courses"), "session has ended")

    def test_change_password(self):
        student = self.login("s.ahmed")
        self.refused(student("change_password", old_password="x", password="long enough pw"), "wrong")
        old = PASSWORDS["s.ahmed"]
        self.refused(student("change_password", old_password=old, password="short"), "at least")
        self.refused(student("change_password", old_password=old, password="é" * 40), "longer")
        self.assertTrue(student("change_password", old_password=old, password="long enough pw")["ok"])
        self.assertTrue(student("view_results")["ok"])
        self.assertFalse(self.password_step("s.ahmed", old)[1]["ok"])
        self.assertTrue(self.password_step("s.ahmed", "long enough pw")[1]["ok"])


if __name__ == "__main__":
    unittest.main()
