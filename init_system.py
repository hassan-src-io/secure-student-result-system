"""First-time setup: creates the keys, the database and invented demo data.

    python init_system.py
    python init_system.py --server-name 192.168.56.10     server runs in a VM

The demo logins are in DEMO_USERS below. They are invented and for the lab only.
"""

import argparse
import sys
from pathlib import Path

import security
from server import DEFAULT_DATA, Service, Session

# username, full name, role, password, student ID number
DEMO_USERS = [
    ("admin", "Exam Office", "admin", "Admin-Lab-2026", None),
    ("t.khan", "Dr. Sara Khan", "teacher", "Teacher-Lab-2026", None),
    ("t.ali", "Dr. Bilal Ali", "teacher", "Teacher2-Lab-2026", None),
    ("s.ahmed", "Omar Ahmed", "student", "Student-Lab-2026", "STU-900101"),
    ("s.noor", "Aisha Noor", "student", "Student2-Lab-2026", "STU-900102"),
    ("s.raza", "Hamza Raza", "student", "Student3-Lab-2026", "STU-900103"),
]
DEMO_COURSES = [
    ("CS-301", "Information Security", 3, "t.khan"),
    ("CS-302", "Operating Systems", 4, "t.khan"),
    ("MT-201", "Linear Algebra", 3, "t.ali"),
]
# course, student, assignment, midterm, final
DEMO_MARKS = [
    ("CS-301", "s.ahmed", 17, 25, 41), ("CS-302", "s.ahmed", 15, 22, 36),
    ("MT-201", "s.ahmed", 18, 27, 44), ("CS-301", "s.noor", 19, 28, 47),
    ("CS-302", "s.noor", 16, 24, 40), ("CS-301", "s.raza", 11, 16, 27),
]  # s.noor and s.raza still miss marks in MT-201


def run(service, username, action, /, **fields):
    """Use the server's own checked actions, as if `username` had logged in."""
    user = service.db.user_by_name(username)
    session = Session("setup")
    session.user_id, session.password_hash = user["id"], user["password_hash"]
    session.authenticated = True
    reply = service.handle(session, {"action": action, **fields})
    if not reply["ok"]:
        raise RuntimeError(f"{action}: {reply['error']}")
    return reply


def initialise(data_dir, server_names=()):
    data_dir = Path(data_dir)
    if data_dir.exists() and any(data_dir.iterdir()):
        raise FileExistsError(f"{data_dir} is not empty")
    data_dir.mkdir(parents=True, exist_ok=True)
    security.restrict_to_owner(data_dir)
    security.generate_keys(data_dir / "keys", server_names)
    service = Service(data_dir)
    try:
        username, full_name, role, password, _ = DEMO_USERS[0]
        service.db.add_user(username, full_name, role, security.hash_password(password))
        for username, full_name, role, password, student_no in DEMO_USERS[1:]:
            run(service, "admin", "create_user", username=username, full_name=full_name,
                role=role, password=password, student_no=student_no)
        teachers = {}
        for code, title, hours, teacher in DEMO_COURSES:
            run(service, "admin", "create_course", course=code, title=title,
                credit_hours=hours, teacher=teacher)
            teachers[code] = teacher
            for student in (u[0] for u in DEMO_USERS if u[2] == "student"):
                run(service, "admin", "enrol_student", student=student, course=code)
        for code, student, assignment, midterm, final in DEMO_MARKS:
            run(service, teachers[code], "enter_marks", course=code, student=student,
                assignment=assignment, midterm=midterm, final=final)
    finally:
        service.close()


def main():
    parser = argparse.ArgumentParser(description="Create keys, database and demo data")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--server-name", action="append", default=[],
                        help="extra IP address or host name for the TLS certificate")
    args = parser.parse_args()
    try:
        initialise(args.data, args.server_name)
    except FileExistsError as exc:
        sys.exit(f"{exc}. To start again, delete that folder yourself first"
                 " (this destroys all keys and results).")
    print(f"Created keys, database and demo data in {args.data}")
    print("The demo usernames and passwords are listed in DEMO_USERS in init_system.py.")


if __name__ == "__main__":
    main()
