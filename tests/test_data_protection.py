import copy
import json
import subprocess
import sys
import unittest

from helpers import ROOT, SystemTest
import security

AHMED_301 = ("student_id = (SELECT id FROM users WHERE username = 's.ahmed')"
             " AND course_id = (SELECT id FROM courses WHERE code = 'CS-301')")


class DataProtectionTest(SystemTest):
    def sign(self, student="s.ahmed"):
        return self.login("admin")("sign_sheet", student=student)

    def first_status(self):
        return self.login("s.ahmed")("view_results")["results"][0]["status"]

    def test_marks_and_ids_are_not_readable_in_the_file(self):
        self.sign()
        raw = (self.data / "results.db").read_bytes()
        for secret in (b"STU-9001", b"midterm", b"assignment", b"signature"):
            self.assertNotIn(secret, raw)
        reply = self.login("s.ahmed")("view_results")
        self.assertEqual(reply["student_no"], "STU-900101")
        self.assertEqual(reply["results"][0]["total"], 83)

    def test_same_value_encrypts_differently(self):
        keys = self.service.keys
        self.assertNotEqual(keys.encrypt(1, "c"), keys.encrypt(1, "c"))
        self.assertEqual(keys.decrypt(keys.encrypt(1, "c"), "c"), 1)
        with self.assertRaises(security.TamperedError):
            keys.decrypt(keys.encrypt(1, "c"), "other")

    def test_aes_key_is_stored_wrapped(self):
        wrapped = (self.data / "keys" / security.WRAPPED_DATA_KEY).read_bytes()
        self.assertEqual(len(wrapped), security.RSA_BITS // 8)

    def test_edited_mark_is_flagged(self):
        self.sql(f"UPDATE results SET marks_enc = zeroblob(60) WHERE {AHMED_301}")
        self.assertEqual(self.first_status(), "TAMPERED")
        admin = self.login("admin")
        self.assertEqual(admin("integrity_scan")["tampered"], ["s.ahmed/CS-301"])
        self.assertIn("TAMPERED", str(admin("audit_log")["entries"]))
        self.refused(admin("sign_sheet", student="s.ahmed"), "TAMPERED")

    def test_text_in_place_of_ciphertext_is_flagged(self):
        self.sql(f"UPDATE results SET marks_enc = '100' WHERE {AHMED_301}")
        self.assertEqual(self.first_status(), "TAMPERED")

    def test_better_marks_copied_from_another_student_are_flagged(self):
        self.sql("UPDATE results SET (marks_enc, updated_by, updated_at, row_hash) ="
                 " (SELECT marks_enc, updated_by, updated_at, row_hash FROM results r"
                 "  JOIN users u ON u.id = r.student_id WHERE u.username = 's.noor' LIMIT 1)"
                 f" WHERE {AHMED_301}")
        self.assertEqual(self.first_status(), "TAMPERED")

    def test_changed_editor_and_recalculated_plain_hash_are_flagged(self):
        import hashlib
        self.sql(f"UPDATE results SET updated_by = 1, row_hash = ? WHERE {AHMED_301}",
                 (hashlib.sha256(b"guess").hexdigest(),))
        self.assertEqual(self.first_status(), "TAMPERED")

    def test_teacher_can_repair_tampered_marks(self):
        self.sql(f"UPDATE results SET marks_enc = x'00' WHERE {AHMED_301}")
        teacher = self.login("t.khan")
        self.assertTrue(teacher("enter_marks", course="CS-301", student="s.ahmed", assignment=17,
                                midterm=25, final=41, reason="Restored")["ok"])
        self.assertEqual(self.first_status(), "ok")
        self.assertEqual(teacher("grade_changes", course="CS-301")["changes"][-1]["old"], "TAMPERED")

    def test_genuine_sheet_verifies_and_any_change_fails(self):
        sheet = self.sign()["sheet"]
        public = security.load_public_key(self.data / "keys" / security.SIGNING_PUBLIC)
        self.assertTrue(security.verify_sheet(json.loads(json.dumps(sheet)), public))
        for path, value in ((("payload", "results", 0, "final"), 50), (("payload", "gpa"), 4.0),
                            (("payload", "full_name"), "Someone Else"), (("signature",), "AAAA"),
                            (("algorithm",), "none")):
            forged = copy.deepcopy(sheet)
            node = forged
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            self.assertFalse(security.verify_sheet(forged, public), path)
        for junk in (None, [], {}, "x", {"payload": 1, "algorithm": 2, "signature": 3}):
            self.assertFalse(security.verify_sheet(junk, public))

    def test_offline_verifier_program(self):
        text = json.dumps(self.sign()["sheet"])
        public = self.data / "keys" / security.SIGNING_PUBLIC
        duplicate = text.replace('"final": 41', '"final": 50, "final": 41')
        self.assertNotEqual(duplicate, text)
        for content, code, word in ((text, 0, "VALID"), (duplicate, 1, "INVALID"),
                                    (text.replace('"final": 41', '"final": 50'), 1, "INVALID")):
            file = self.data / "sheet.json"
            file.write_text(content, encoding="utf-8")
            done = subprocess.run([sys.executable, ROOT / "verify_sheet.py", file,
                                   "--public-key", public], capture_output=True, text=True)
            self.assertEqual(done.returncode, code, done)
            self.assertIn(word, done.stdout + done.stderr)

    def test_signed_results_are_final_until_reopened(self):
        self.assertTrue(self.sign()["ok"])
        teacher, admin = self.login("t.khan"), self.login("admin")
        change = {"course": "CS-301", "student": "s.ahmed", "assignment": 20, "midterm": 30,
                  "final": 50, "reason": "x"}
        self.refused(teacher("enter_marks", **change), "final")
        self.refused(admin("sign_sheet", student="s.ahmed"), "final")
        self.assertTrue(self.login("s.ahmed")("get_sheet")["ok"])
        self.assertTrue(admin("reopen_sheet", student="s.ahmed", reason="Appeal")["ok"])
        self.assertTrue(teacher("enter_marks", **change)["ok"])

    def test_incomplete_results_cannot_be_signed(self):
        self.refused(self.sign("s.noor"), "missing in MT-201")


if __name__ == "__main__":
    unittest.main()
