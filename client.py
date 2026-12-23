"""Console client with a menu for each role.

    python client.py               connect to the hardened server (TLS)
    python client.py --lab-v1      connect to 'server.py --lab-v1' (plain TCP)

The menus are only a convenience. The server checks every request again, so
changing this file does not give anyone more rights.
"""

import argparse
import getpass
import json
import re
import socket
import ssl
import sys
from pathlib import Path

import security

HERE = Path(__file__).resolve().parent
KEYS = HERE / "data" / "keys"


class Connection:
    """Sends one JSON line per request and reads one JSON line back."""

    def __init__(self, host, port, tls_cert=None):
        sock = socket.create_connection((host, port), timeout=30)
        try:
            if tls_cert:
                sock = security.client_tls_context(tls_cert).wrap_socket(
                    sock, server_hostname=host)
        except BaseException:
            sock.close()
            raise
        self._sock = sock
        self._reader = sock.makefile("rb")

    def request(self, action, **fields):
        self._sock.sendall(json.dumps({"action": action, **fields}).encode() + b"\n")
        line = self._reader.readline()
        if not line:
            raise ConnectionError("The server closed the connection (idle too long?).")
        return json.loads(line)

    def close(self):
        self._reader.close()
        self._sock.close()


# ---------------------------------------------------------- input / output

def ask(prompt):
    return input(f"{prompt}: ").strip()


def ask_secret(prompt):
    if sys.stdin.isatty():
        return getpass.getpass(f"{prompt}: ")
    return input(f"{prompt}: ")


def ask_new_password():
    while True:
        password = ask_secret(f"New password (at least {security.MIN_PASSWORD_LENGTH} characters)")
        if password == ask_secret("Repeat the new password"):
            return password
        print("The two passwords are different. Try again.")


def ask_number(prompt, kind=float):
    while True:
        try:
            return kind(ask(prompt))
        except ValueError:
            print("Please enter a number.")


def table(rows, columns):
    """Print a list of dicts; `columns` maps keys to headings."""
    if not rows:
        print("  (nothing to show)")
        return
    cells = [[str(row.get(key, "-")) for key in columns] for row in rows]
    widths = [max(len(text) for text in column) for column in zip(columns.values(), *cells)]
    for line in [list(columns.values()), ["-" * w for w in widths], *cells]:
        print("  " + "  ".join(text.ljust(w) for text, w in zip(line, widths)).rstrip())


RESULT_COLUMNS = {
    "course": "Course", "title": "Title", "credit_hours": "Cr", "assignment": "Asgn/20",
    "midterm": "Mid/30", "final": "Final/50", "total": "Total", "grade": "Grade"}


def show_sheet(payload):
    print(f"\n  RESULT SHEET {payload['sheet_id']}")
    print(f"  {payload['full_name']} ({payload['student']}), ID {payload['student_no']}")
    table(payload["results"], RESULT_COLUMNS)
    print(f"  GPA {payload['gpa']}   Signed by {payload['signed_by']} at {payload['signed_at']}")


# ------------------------------------------------------------ menu actions

class Menu:
    def __init__(self, connection, user, public_key_file):
        self.connection = connection
        self.user = user
        self.public_key_file = public_key_file

    def call(self, action, **fields):
        """Send a request; print the error and return None if it is refused."""
        reply = self.connection.request(action, **fields)
        if not reply["ok"]:
            print(f"  ! {reply['error']}")
            return None
        return reply

    def done(self, reply, message):
        if reply:
            print(f"  {message}")

    # every role
    def courses(self):
        if reply := self.call("list_courses"):
            table(reply["courses"], {"course": "Course", "title": "Title",
                                     "credit_hours": "Cr", "teacher": "Teacher"})

    def change_password(self):
        old = ask_secret("Current password")
        self.done(self.call("change_password", old_password=old, password=ask_new_password()),
                  "Password changed.")

    # student and admin
    def _student(self):
        return self.user["username"] if self.user["role"] == "student" else ask("Student username")

    def results(self):
        reply = self.call("view_results", student=self._student())
        if not reply:
            return
        print(f"\n  {reply['full_name']} ({reply['student']}), ID {reply['student_no']}")
        table(reply["results"], {**RESULT_COLUMNS, "status": "Status"})
        print(f"  GPA {reply['gpa'] if reply['gpa'] is not None else '-'}"
              f"   {'Signed and final' if reply['signed'] else 'Provisional (not signed)'}")
        if any(line["status"] == "TAMPERED" for line in reply["results"]):
            print("  WARNING: a mark was changed outside the system and is not shown.")

    def sheet(self):
        reply = self.call("get_sheet", student=self._student())
        if reply:
            self._show_and_save(reply["sheet"])

    def _show_and_save(self, sheet):
        show_sheet(sheet["payload"])
        if self.public_key_file.exists():
            valid = security.verify_sheet(sheet, security.load_public_key(self.public_key_file))
            print(f"  Signature: {'VALID' if valid else 'INVALID - do not trust this sheet'}")
        name = re.sub(r"[^A-Za-z0-9_.]", "_", sheet["payload"]["student"])
        path = Path(f"result_sheet_{name}.json")
        if ask(f"Save as {path}? (y/n)").lower() == "y":
            path.write_text(json.dumps(sheet, indent=2), encoding="utf-8")
            print(f"  Saved. Check it with: python verify_sheet.py {path}")

    # teacher
    def course_results(self):
        if reply := self.call("course_results", course=ask("Course code")):
            table(reply["results"], {
                "student": "Student", "full_name": "Name", "assignment": "Asgn/20",
                "midterm": "Mid/30", "final": "Final/50", "total": "Total", "grade": "Grade",
                "status": "Status"})

    def enter_marks(self):
        fields = {"course": ask("Course code"), "student": ask("Student username"),
                  "assignment": ask_number("Assignment (0-20)"),
                  "midterm": ask_number("Midterm (0-30)"),
                  "final": ask_number("Final (0-50)"),
                  "reason": ask("Reason (needed when changing existing marks)")}
        if reply := self.call("enter_marks", **fields):
            result = reply["result"]
            print(f"  Saved: total {result['total']}, grade {result['grade']}.")

    def grade_changes(self):
        if reply := self.call("grade_changes", course=ask("Course code")):
            table(reply["changes"], {"when": "When (UTC)", "student": "Student", "old": "Old",
                                     "new": "New", "changed_by": "By", "reason": "Reason"})

    # admin
    def users(self):
        if reply := self.call("list_users"):
            table(reply["users"], {"username": "Username", "full_name": "Name", "role": "Role",
                                   "student_no": "Student ID", "status": "Status"})

    def create_user(self):
        fields = {"username": ask("Username"), "full_name": ask("Full name"),
                  "role": ask("Role (student/teacher/admin)")}
        if fields["role"].lower() == "student":
            fields["student_no"] = ask("Student ID number")
        self.done(self.call("create_user", **fields, password=ask_new_password()), "User created.")

    def set_active(self):
        username = ask("Username")
        active = ask("Enable or disable? (e/d)").lower()
        if active not in ("e", "d"):
            print("  Nothing changed.")
            return
        self.done(self.call("set_active", username=username, active=active == "e"),
                  "Account updated.")

    def unlock_user(self):
        self.done(self.call("unlock_user", username=ask("Username")), "Account unlocked.")

    def reset_password(self):
        self.done(self.call("reset_password", username=ask("Username"),
                            password=ask_new_password()), "Password reset.")

    def create_course(self):
        self.done(self.call("create_course", course=ask("Course code"), title=ask("Title"),
                            credit_hours=ask_number("Credit hours (1-6)", int),
                            teacher=ask("Teacher username")), "Course created.")

    def enrol(self):
        self.done(self.call("enrol_student", student=ask("Student username"),
                            course=ask("Course code")), "Student enrolled.")

    def sign(self):
        if reply := self.call("sign_sheet", student=ask("Student username")):
            self._show_and_save(reply["sheet"])

    def reopen(self):
        self.done(self.call("reopen_sheet", student=ask("Student username"), reason=ask("Reason")),
                  "Results reopened; marks can be changed and must be signed again.")

    def integrity(self):
        if reply := self.call("integrity_scan"):
            print(f"  {reply['checked']} result rows checked.")
            for name in reply["tampered"]:
                print(f"  TAMPERED: {name}")
            if not reply["tampered"]:
                print("  No tampering found.")

    def audit(self):
        if reply := self.call("audit_log"):
            table(reply["entries"], {"timestamp": "When (UTC)", "user": "User",
                                     "action": "Action", "target": "Target",
                                     "outcome": "Outcome", "detail": "Detail"})

    ITEMS = {
        "student": [("My courses", courses), ("My results", results),
                    ("My signed result sheet", sheet)],
        "teacher": [("My courses", courses), ("Results of a course", course_results),
                    ("Enter or change marks", enter_marks), ("Grade change log", grade_changes)],
        "admin": [("Courses", courses), ("Results of a student", results),
                  ("Signed result sheet of a student", sheet),
                  ("Approve and sign results", sign), ("Reopen signed results", reopen),
                  ("Users", users), ("Create user", create_user),
                  ("Enable or disable user", set_active), ("Unlock user", unlock_user),
                  ("Reset a password", reset_password), ("Create course", create_course),
                  ("Enrol student", enrol), ("Grade change log", grade_changes),
                  ("Integrity check of all results", integrity), ("Audit log", audit)],
    }

    def run(self):
        items = [*self.ITEMS[self.user["role"]], ("Change my password", Menu.change_password)]
        while True:
            print(f"\n=== {self.user['full_name']} ({self.user['role']}) ===")
            for number, (label, _) in enumerate(items, 1):
                print(f" {number:2}. {label}")
            print("  0. Log out")
            choice = ask("Choice")
            if choice == "0":
                self.connection.request("logout")
                return
            if choice.isascii() and choice.isdigit() and 1 <= int(choice) <= len(items):
                items[int(choice) - 1][1](self)
            else:
                print("  Please choose a number from the menu.")


def log_in(connection):
    reply = connection.request(
        "login", username=ask("Username"), password=ask_secret("Password"))
    if reply.get("otp_required"):
        print("  A 6-digit code was sent to you (lab: run otp_viewer.py on the server).")
        while True:
            reply = connection.request("otp", code=ask("One-time code"))
            if reply["ok"] or reply.get("login_again", True):
                break
            print(f"  ! {reply['error']}")
    if not reply["ok"]:
        print(f"  ! {reply['error']}")
        return None
    return reply


def lab_menu(connection):
    """The injectable v1 functions, over the network."""
    if ask("Try the weak v1 login (l) or v1 search (s)").lower() == "l":
        reply = connection.request("v1_login", username=ask("Username"), password=ask("Password"))
        print(f"  SQL: {reply.get('sql')}")
        print(f"  {'LOGGED IN as ' + str(reply['user']) if reply.get('user') else 'Login refused'}")
    else:
        reply = connection.request("v1_search", student=ask("Student username"))
        print(f"  SQL: {reply.get('sql')}")
        table(reply.get("rows", []), {"student": "Student", "course": "Course", "marks": "Marks"})
    if reply.get("error"):
        print(f"  ! {reply['error']}")


def main():
    parser = argparse.ArgumentParser(description="Secure Student Result System client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--cert", type=Path, default=KEYS / security.TLS_CERT,
                        help="the server's certificate (tls_cert.pem)")
    parser.add_argument("--public-key", type=Path, default=KEYS / security.SIGNING_PUBLIC,
                        help="public key for checking result sheets")
    parser.add_argument("--lab-v1", action="store_true", help="INSECURE: plain TCP, lab only")
    args = parser.parse_args()
    port = args.port or (5000 if args.lab_v1 else 5443)
    if not args.lab_v1 and not args.cert.exists():
        sys.exit(f"Server certificate not found: {args.cert}")

    connection = None
    try:
        connection = Connection(args.host, port, None if args.lab_v1 else args.cert)
        print(f"Connected to {args.host}:{port} "
              + ("WITHOUT encryption (lab)" if args.lab_v1 else "over TLS"))
        while True:
            options = "1 = log in, 0 = quit" + (", 9 = weak v1 demo" if args.lab_v1 else "")
            choice = ask(f"\n{options}")
            if choice == "0":
                return
            if choice == "9" and args.lab_v1:
                lab_menu(connection)
            elif choice == "1" and (user := log_in(connection)):
                Menu(connection, user, args.public_key).run()
    except ssl.SSLCertVerificationError as exc:
        sys.exit(f"The server's certificate is not trusted: {exc.verify_message}")
    except (OSError, ValueError) as exc:
        sys.exit(f"Connection problem: {exc}")
    except (EOFError, KeyboardInterrupt):
        print()
    finally:
        if connection:
            connection.close()


if __name__ == "__main__":
    main()
