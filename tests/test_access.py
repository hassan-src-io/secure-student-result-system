import unittest

from helpers import SystemTest
from server import PERMISSIONS

MARKS = {"assignment": 10, "midterm": 20, "final": 30}


class AccessTest(SystemTest):
    def test_every_action_against_every_role(self):
        """Requests go straight to the server, so no client menu is involved."""
        shared = {"logout", "change_password", "list_courses"}
        allowed = {
            "student": shared | {"view_results", "get_sheet"},
            "teacher": shared | {"course_results", "enter_marks", "grade_changes"},
            "admin": shared | {
                "view_results", "get_sheet", "grade_changes", "list_users", "create_user",
                "set_active", "unlock_user", "reset_password", "create_course", "enrol_student",
                "sign_sheet", "reopen_sheet", "integrity_scan", "audit_log"},
        }
        self.assertEqual(set(PERMISSIONS), set.union(*allowed.values()))
        for username, role in (("s.ahmed", "student"), ("t.khan", "teacher"), ("admin", "admin")):
            call = self.login(username)
            for action in sorted(PERMISSIONS, key=lambda a: a == "logout"):
                denied = "may not do this" in call(action).get("error", "")
                self.assertEqual(denied, action not in allowed[role], (role, action))

    def test_nothing_works_without_login(self):
        from server import Session
        for action in PERMISSIONS:
            self.refused(self.service.handle(Session(), {"action": action}), "log in")

    def test_client_cannot_claim_a_role(self):
        student = self.login("s.ahmed")
        self.refused(student("audit_log", role="admin", user_id=1, authenticated=True), "denied")

    def test_student_sees_only_own_results(self):
        student = self.login("s.ahmed")
        self.assertEqual(student("view_results")["student"], "s.ahmed")
        for action in ("view_results", "get_sheet"):
            for other in ("s.noor", "nobody", "' OR '1'='1", ["s.noor"]):
                self.refused(student(action, student=other), "only see your own")

    def test_teacher_reaches_only_own_courses(self):
        teacher = self.login("t.khan")
        for action in ("course_results", "enter_marks", "grade_changes"):
            for course in ("MT-201", "XX-999", "' OR '1'='1"):
                self.refused(teacher(action, course=course, student="s.ahmed", **MARKS),
                             "not one of your courses")

    def test_sql_injection_does_not_work_on_the_real_server(self):
        attack = "' OR '1'='1"
        self.assertFalse(self.password_step("admin", attack)[1]["ok"])
        self.assertFalse(self.password_step(attack, attack)[1]["ok"])
        self.refused(self.login("admin")("view_results", student=attack), "No such student")

    def test_marks_are_validated(self):
        teacher = self.login("t.khan")
        for bad in (-1, 21, float("nan"), float("inf"), True, "10", None, 10**400):
            reply = teacher("enter_marks", course="CS-301", student="s.ahmed", reason="x",
                            **{**MARKS, "assignment": bad})
            self.refused(reply, "must be a number")

    def test_changing_marks_needs_a_reason_and_is_logged(self):
        teacher = self.login("t.khan")
        fields = {"course": "CS-301", "student": "s.ahmed", **MARKS}
        self.refused(teacher("enter_marks", **fields), "'reason' is required")
        result = teacher("enter_marks", **fields, reason="Re-marked")["result"]
        self.assertEqual((result["total"], result["grade"]), (60, "C+"))
        last = teacher("grade_changes", course="cs-301")["changes"][-1]
        self.assertEqual((last["old"], last["new"], last["reason"]), ("83", "60", "Re-marked"))

    def test_gpa(self):
        reply = self.login("s.ahmed")("view_results")
        self.assertEqual([r["grade"] for r in reply["results"]], ["A-", "B", "A"])
        self.assertEqual(reply["gpa"], round((3.7 * 3 + 3.0 * 4 + 4.0 * 3) / 10, 2))

    def test_user_and_course_creation_rules(self):
        admin = self.login("admin")
        user = {"username": "s.new", "full_name": "New", "role": "student",
                "student_no": "STU-1", "password": "a good long one"}
        for change, error in (({"username": "s.ahmed"}, "taken"), ({"username": "a b"}, "Usernames"),
                              ({"role": "root"}, "role"), ({"student_no": "STU-900101"}, "in use"),
                              ({"password": "short"}, "at least"),
                              ({"full_name": "x\x1b[2J"}, "not valid")):
            self.refused(admin("create_user", **{**user, **change}), error)
        self.assertTrue(admin("create_user", **user)["ok"])
        self.refused(admin("set_active", username="admin", active=False), "your own")
        course = {"course": "CS-9", "title": "T", "credit_hours": 3, "teacher": "t.ali"}
        for change, error in (({"credit_hours": 9}, "Credit"), ({"teacher": "s.noor"}, "teacher"),
                              ({"course": "CS-301"}, "exists")):
            self.refused(admin("create_course", **{**course, **change}), error)
        self.assertTrue(admin("create_course", **course)["ok"])
        self.assertTrue(admin("enrol_student", student="s.new", course="CS-9")["ok"])
        self.refused(admin("enrol_student", student="s.new", course="CS-9"), "already")

    def test_audit_log_records_events_and_refusals(self):
        self.password_step("s.noor", "wrong")
        self.login("t.khan")("enter_marks", course="CS-301", student="s.ahmed", reason="x", **MARKS)
        self.login("s.ahmed")("audit_log")
        admin = self.login("admin")
        admin("sign_sheet", student="s.ahmed")
        seen = {(e["user"], e["action"], e["target"], e["outcome"])
                for e in admin("audit_log", limit=500)["entries"]}
        for expected in (("s.noor", "login", "local", "FAILED"),
                         ("t.khan", "otp", "local", "OK"),
                         ("t.khan", "enter_marks", "s.ahmed/CS-301", "OK"),
                         ("s.ahmed", "audit_log", "", "DENIED"),
                         ("admin", "sign_sheet", "s.ahmed", "OK")):
            self.assertIn(expected, seen)

    def test_audit_log_is_append_only(self):
        import sqlite3
        for statement in ("DELETE FROM audit_log", "UPDATE audit_log SET user = 'x'"):
            with self.assertRaisesRegex(sqlite3.Error, "append-only"):
                self.sql(statement)


if __name__ == "__main__":
    unittest.main()
