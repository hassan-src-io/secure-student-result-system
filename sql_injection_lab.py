"""SQL injection, before and after. LAB ONLY.

    python sql_injection_lab.py

v1_vulnerable_* join the input into the SQL text. v2_secure_* pass it as a
parameter. Both use a throw-away in-memory database with invented data, never
the real one.
"""

import sqlite3
import threading

PAYLOAD = "' OR '1'='1"


def lab_database():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (username TEXT, password TEXT, role TEXT);
        CREATE TABLE results (student TEXT, course TEXT, marks INTEGER);
        INSERT INTO users VALUES ('admin', 'plain-admin-pw', 'admin'),
            ('s.ahmed', 'plain-omar-pw', 'student'), ('s.noor', 'plain-aisha-pw', 'student');
        INSERT INTO results VALUES ('s.ahmed', 'CS-301', 83), ('s.ahmed', 'MT-201', 89),
            ('s.noor', 'CS-301', 94), ('s.raza', 'CS-301', 54);
    """)
    return conn


# ------------------------------------------------------ v1: DO NOT COPY THIS

def v1_login_sql(username, password):
    return ("SELECT username, role FROM users WHERE username = '" + username
            + "' AND password = '" + password + "'")


def v1_search_sql(student):
    return "SELECT student, course, marks FROM results WHERE student = '" + student + "'"


def v1_vulnerable_login(conn, username, password):
    return conn.execute(v1_login_sql(username, password)).fetchone()


def v1_vulnerable_search(conn, student):
    return conn.execute(v1_search_sql(student)).fetchall()


# --------------------------------------------------------- v2: parameterised
# The passwords stay plain in this lab table so that the query is the only
# difference between v1 and v2. The real login in server.py uses bcrypt.

def v2_secure_login(conn, username, password):
    return conn.execute("SELECT username, role FROM users WHERE username = ? AND password = ?",
                        (username, password)).fetchone()


def v2_secure_search(conn, student):
    return conn.execute("SELECT student, course, marks FROM results WHERE student = ?",
                        (student,)).fetchall()


def network_actions():
    """v1 as server actions, so the attack can also be run over the network."""
    conn = lab_database()
    lock = threading.Lock()

    def guarded(build_sql, run):
        def action(request):
            sql = ""
            try:
                with lock:
                    sql = build_sql(request)
                    return {"ok": True, "sql": sql, **run(request)}
            except (sqlite3.Error, sqlite3.Warning, KeyError, TypeError, ValueError) as exc:
                return {"ok": False, "sql": sql, "error": str(exc)}
        return action

    def login(request):
        row = v1_vulnerable_login(conn, request["username"], request["password"])
        return {"user": dict(row) if row else None}

    def search(request):
        return {"rows": [dict(r) for r in v1_vulnerable_search(conn, request["student"])]}

    return {
        "v1_login": guarded(lambda r: v1_login_sql(r["username"], r["password"]), login),
        "v1_search": guarded(lambda r: v1_search_sql(r["student"]), search),
    }


def main():
    conn = lab_database()

    def show(title, rows):
        print(f"  {title}: {len(rows)} row(s)")
        for row in rows:
            print("     ", dict(row))

    print("SEARCH with a normal value: s.ahmed")
    show("v1", v1_vulnerable_search(conn, "s.ahmed"))
    show("v2", v2_secure_search(conn, "s.ahmed"))
    print(f"\nSEARCH with the attack value: {PAYLOAD}")
    print("  v1 runs:", v1_search_sql(PAYLOAD))
    show("v1 (every student leaked)", v1_vulnerable_search(conn, PAYLOAD))
    show("v2 (treated as a strange name)", v2_secure_search(conn, PAYLOAD))
    print(f"\nLOGIN as admin with the password: {PAYLOAD}")
    print("  v1 runs:", v1_login_sql("admin", PAYLOAD))
    for name, login in (("v1", v1_vulnerable_login), ("v2", v2_secure_login)):
        row = login(conn, "admin", PAYLOAD)
        print(f"  {name}: {'LOGGED IN as ' + str(dict(row)) if row else 'login refused'}")


if __name__ == "__main__":
    main()
