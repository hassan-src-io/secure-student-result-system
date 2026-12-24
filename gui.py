"""Simple windows for demonstrating the system without typing commands.

    python gui.py                          opens all three windows
    python gui.py server | phone | client  opens one of them

On Windows, double-click "Start Demo.bat". The three windows are separate programs.
The client talks to the server over the same TLS connection as client.py, and the
security code in server.py and security.py is used unchanged.
"""

import argparse
import copy
import json
import os
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import tkinter as tk
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, ttk

import security
import sql_injection_lab as lab
from client import RESULT_COLUMNS, Connection
from init_system import DEMO_COURSES, DEMO_USERS, initialise
from server import DEFAULT_DATA, TLS_PORT, ResultServer, Service
from verify_sheet import no_duplicates

HERE = Path(__file__).resolve().parent
NAVY, PAPER, INK, MUTED = "#17365d", "#ffffff", "#1c2430", "#5a6675"
COLOURS = {"ok": ("#e3f4e8", "#14602b"), "refused": ("#fde8e6", "#9c1c12"),
           "warning": ("#fff1d6", "#7a4a00"), "busy": ("#e8eef6", NAVY)}
STUDENTS = tuple(u[0] for u in DEMO_USERS if u[2] == "student")
ACCOUNTS = tuple(u[0] for u in DEMO_USERS)
COURSES = tuple(c[0] for c in DEMO_COURSES)


# ------------------------------------------------------------ shared pieces

class Window:
    """A window whose slow work runs in the background, so it never freezes."""

    def __init__(self, title, geometry=None):
        self.root = tk.Tk()
        self.root.title(title)
        self.root.configure(bg=PAPER)
        self.root.geometry(geometry or "820x640")
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            tkfont.nametofont(name).configure(family="Segoe UI", size=10)
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=PAPER, foreground=INK)
        style.configure("Treeview", background=PAPER, fieldbackground=PAPER,
                        rowheight=tkfont.nametofont("TkDefaultFont").metrics("linespace") + 8)
        style.configure("Treeview.Heading", background="#e8eef6")
        style.configure("TNotebook.Tab", padding=(14, 6), background="#e8eef6", foreground=NAVY)
        style.map("TNotebook.Tab", background=[("selected", NAVY)],
                  foreground=[("selected", "white")])
        self._queue = queue.Queue()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(50, self._poll)

    def close(self):
        for timer in self.root.tk.splitlist(self.root.tk.call("after", "info")):
            self.root.after_cancel(timer)
        self.root.destroy()

    def later(self, function, *args):
        """Safe to call from any thread: runs `function` in the window's own thread."""
        self._queue.put((function, args))

    def background(self, work, done):
        def job():
            result, error = None, None
            try:
                result = work()
            except Exception as exc:  # shown to the user by `done`
                error = exc
            self.later(done, result, error)
        threading.Thread(target=job, daemon=True).start()

    def _poll(self):
        while True:
            try:
                function, args = self._queue.get_nowait()
            except queue.Empty:
                break
            function(*args)
        self.root.after(50, self._poll)


def label(parent, text="", size=10, bold=False, colour=INK, **options):
    """A text label that wraps to the width it is given."""
    widget = tk.Label(parent, text=text, bg=options.pop("bg", parent["bg"]), fg=colour,
                      justify="left", anchor="w",
                      font=("Segoe UI", size, "bold" if bold else "normal"), **options)
    widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(80, e.width - 12)))
    return widget


def button(parent, text, command, main=False):
    return tk.Button(parent, text=text, command=command, relief="flat", cursor="hand2",
                     bg=NAVY if main else "#e8eef6", fg="white" if main else NAVY,
                     activebackground="#2a558c" if main else "#d3deec",
                     activeforeground="white" if main else NAVY,
                     padx=12, pady=4, font=("Segoe UI", 10, "bold" if main else "normal"))


def text_area(parent, **options):
    """A read-only, scrollable text box. Returns (frame, text)."""
    frame = tk.Frame(parent, bg=PAPER)
    text = tk.Text(frame, wrap="word", relief="flat", bg="#f6f8fb", fg=INK, padx=10, pady=8,
                   state="disabled", height=5, width=20, **options)
    bar = ttk.Scrollbar(frame, command=text.yview)
    text.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    text.pack(side="left", fill="both", expand=True)
    return frame, text


# ------------------------------------------------------------ server window

# action: (what the user asked for, what the server does when it is allowed)
ACTION_TEXT = {
    "logout": ("log out", "Session ended."),
    "change_password": ("change the password", "New salted bcrypt hash stored."),
    "list_courses": ("see the course list", "Sent only the courses this user may see."),
    "view_results": ("see a student's results",
                     "Checked the hash of every row, then decrypted the marks with AES."),
    "get_sheet": ("get a signed result sheet", "Decrypted the sheet and checked its RSA signature."),
    "course_results": ("see the results of a course",
                       "Checked the hash of every row, then decrypted the marks with AES."),
    "enter_marks": ("enter or change marks",
                    "Encrypted the marks with AES, hashed the row and logged the change."),
    "grade_changes": ("see the grade change log", "Decrypted the change log."),
    "list_users": ("list the users", "Decrypted the student ID numbers for the admin."),
    "create_user": ("create a user", "Password stored only as a salted bcrypt hash."),
    "set_active": ("enable or disable a user", "Account updated."),
    "unlock_user": ("unlock a user", "The account may log in again."),
    "reset_password": ("reset a password", "New salted bcrypt hash stored."),
    "create_course": ("create a course", "Course saved."),
    "enrol_student": ("enrol a student", "Enrolment saved."),
    "sign_sheet": ("approve and sign results",
                   "Signed the result sheet with the university's RSA private key."),
    "reopen_sheet": ("reopen signed results", "Signed sheet withdrawn; marks can change again."),
    "integrity_scan": ("check all results for tampering", "Recalculated the hash of every row."),
    "audit_log": ("read the audit log", "Sent the log."),
}


def explain(user, request, reply, login_detail=""):
    """Turn one request into (headline, [(mark, check), ...], kind, outcome)."""
    action = request.get("action") if isinstance(request, dict) else None
    error = reply.get("error", "")
    if action == "login":
        headline = f"{str(request.get('username'))[:40]} wants to log in"
        if not reply["ok"]:
            return (headline, [("✗", "1 Password")], "refused",
                    f"REFUSED: {login_detail}. The client is only told: \"{error}\"")
        if reply.get("otp_required"):
            return (headline, [("✓", "1 Password"), ("…", "2 One-time code")], "busy",
                    "The password matches its bcrypt hash. Staff need a second factor,"
                    " so a 6-digit code was sent to the phone.")
        return (headline, [("✓", "1 Password"), ("–", "2 Code: staff only")], "ok",
                "LOGGED IN. The password matches its bcrypt hash.")
    name = user["username"] if user else "Someone not logged in"
    if action == "otp":
        headline = f"{name} entered a one-time code"
        if reply["ok"]:
            return (headline, [("✓", "1 Password"), ("✓", "2 One-time code")], "ok",
                    "LOGGED IN. The code is correct and cannot be used again.")
        return (headline, [("✓", "1 Password"), ("✗", "2 One-time code")], "refused",
                f"REFUSED: {error}")

    wanted, done = ACTION_TEXT.get(action, ("do something unknown", ""))
    target = ", ".join(str(request[k])[:40] for k in ("username", "student", "course")
                       if isinstance(request, dict) and request.get(k))
    headline = f"{name} wants to {wanted}" + (f" ({target})" if target else "")
    if user is None or "session has ended" in error:
        return headline, [("✗", "1 Login")], "refused", f"DENIED: {error}"
    checks = [("✓", "1 Password"),
              ("–", "2 Code: staff only") if user["role"] == "student" else ("✓", "2 One-time code")]
    if "may not do this" in error:
        return headline, [*checks, ("✗", "3 Role")], "refused", f"DENIED: {error}"
    checks.append(("✓", f"3 Role: {user['role']}"))
    if error.startswith("Access denied"):
        return headline, [*checks, ("✗", "4 Ownership")], "refused", f"DENIED: {error}"
    if not reply["ok"]:
        return headline, checks, "refused", f"REFUSED: {error}"
    if reply.get("tampered") or "TAMPERED" in [r.get("status") for r in reply.get("results", [])]:
        return (headline, checks, "warning",
                "TAMPERING FOUND: a row does not match its hash, so its marks are not shown.")
    return headline, checks, "ok", f"ALLOWED. {done}"


class WatchedService(Service):
    """The normal service, which also reports each request to the server window."""

    def __init__(self, data_dir, report):
        super().__init__(data_dir)
        self.report = report
        self.stopped = False

    def handle(self, session, request):
        if self.stopped:
            raise ConnectionError("The server was stopped")
        user = self.db.user_by_id(session.user_id) if session.user_id is not None else None
        reply = super().handle(session, request)
        detail = ""
        if isinstance(request, dict) and request.get("action") == "login" and not reply["ok"]:
            detail = self.db.audit_entries(1)[0]["detail"]
        self.report(explain(user, request, reply, detail))
        return reply


class ServerWindow(Window):
    def __init__(self, data, port, geometry=None):
        super().__init__("SERVER - Secure Student Result System", geometry)
        self.data, self.port = data, port
        self.service = self.server = None
        top = tk.Frame(self.root, bg=NAVY, padx=14, pady=10)
        top.pack(fill="x")
        self.status = label(top, "Server is stopped", 14, True, "white")
        self.status.pack(fill="x")
        label(top, "Checks every request: 1 password, 2 one-time code, 3 role, 4 ownership."
              " Only then does it touch the database.", colour="#d3deec").pack(fill="x")
        bar = tk.Frame(self.root, bg=PAPER, padx=14, pady=8)
        bar.pack(fill="x")
        self.toggle = button(bar, "Start server", self.start, main=True)
        self.toggle.pack(side="left")
        button(bar, "Clear screen", self.clear).pack(side="left", padx=8)
        self.reset_button = button(bar, "Reset demo data", self.reset)
        self.reset_button.pack(side="right")
        frame, self.log = text_area(self.root, font=("Segoe UI", 10))
        frame.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self.log.tag_configure("headline", font=("Segoe UI", 11, "bold"), spacing1=10)
        self.log.tag_configure("checks", foreground=MUTED, lmargin1=14, lmargin2=14)
        for kind, (background, colour) in COLOURS.items():
            self.log.tag_configure(kind, background=background, foreground=colour,
                                   lmargin1=14, lmargin2=14, spacing3=2)
        self.say("busy", "Press Start server. Every request from the client will be explained here.")

    def write(self, *parts):
        self.log.configure(state="normal")
        for text, tag in parts:
            self.log.insert("end", text, tag)
        self.log.configure(state="disabled")
        self.log.see("end")

    def say(self, kind, text):
        self.write((text + "\n", kind))

    def show(self, event):
        headline, checks, kind, outcome = event
        self.write((f"{time.strftime('%H:%M:%S')}  {headline}\n", "headline"),
                   ("   ".join(f"{mark} {text}" for mark, text in checks) + "\n", "checks"),
                   (outcome + "\n", kind))

    def clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def _busy(self, text):
        self.status.configure(text=text)
        self.toggle.configure(state="disabled")
        self.reset_button.configure(state="disabled")

    def start(self):
        self._busy("Starting...")

        def work():
            if not (self.data / "results.db").exists():
                self.later(self.say, "busy", "First start: creating keys and demo data...")
                initialise(self.data)
            service = WatchedService(self.data, lambda event: self.later(self.show, event))
            try:
                tls = security.server_tls_context(self.data / "keys")
                server = ResultServer(service, "127.0.0.1", self.port, tls)
            except BaseException:
                service.close()
                raise
            server.start()
            return service, server
        self.background(work, self._started)

    def _started(self, result, error):
        self.reset_button.configure(state="normal")
        self.toggle.configure(state="normal")
        if error:
            self.status.configure(text="Server is stopped")
            hint = (" Another server is probably already running; close it first."
                    if isinstance(error, OSError) and not isinstance(error, FileExistsError) else "")
            self.say("refused", f"The server could not start: {error}.{hint}")
            return
        self.service, self.server = result
        self.status.configure(text=f"● Running on port {self.port}, encrypted with TLS")
        self.toggle.configure(text="Stop server", command=self.stop)
        self.say("ok", "Server started. The AES key was unlocked with the RSA private key.")

    def stop(self):
        if self.server:
            self.service.stopped = True
            self.server.stop()
            self.service.close()
            self.service = self.server = None
            self.say("busy", "Server stopped.")
        self.status.configure(text="Server is stopped")
        self.toggle.configure(text="Start server", command=self.start)

    def reset(self):
        if not messagebox.askyesno(
                "Reset demo data", "This permanently deletes all marks, signed sheets, the audit"
                " log and the keys, and creates fresh demo data.\n\nContinue?", parent=self.root):
            return
        self.stop()
        self._busy("Creating fresh demo data...")
        self.background(lambda: fresh_data(self.data), self._reset_done)

    def _reset_done(self, _result, error):
        self.toggle.configure(state="normal")
        self.reset_button.configure(state="normal")
        self.status.configure(text="Server is stopped")
        if error:
            self.say("refused", f"Reset failed: {error}")
        else:
            self.clear()
            self.say("ok", "Fresh demo data is ready. Press Start server.")

    def close(self):
        self.stop()
        super().close()


def fresh_data(data):
    """Replace the data folder. Refuses to delete anything that is not ours."""
    expected = {"results.db", "results.db-journal", "keys", "otp_outbox.txt"}
    if data.exists():
        unknown = {item.name for item in data.iterdir()} - expected
        if unknown:
            raise RuntimeError(f"{data} also contains {', '.join(sorted(unknown))}")
        for attempt in range(10):  # the phone window may be reading a file right now
            try:
                shutil.rmtree(data)
                break
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.2)
    initialise(data)


# ------------------------------------------------------------- phone window

class PhoneWindow(Window):
    MESSAGE = re.compile(r"To (\S+): your code is (\d{6})")

    def __init__(self, data, geometry=None):
        super().__init__("PHONE - one-time codes", geometry)
        self.outbox = data / "otp_outbox.txt"
        self.position = self.outbox.stat().st_size if self.outbox.exists() else 0
        self.code, self.expires = None, 0
        top = tk.Frame(self.root, bg=NAVY, padx=14, pady=10)
        top.pack(fill="x")
        label(top, "Staff member's phone", 14, True, "white").pack(fill="x")
        label(top, "The second factor: a password alone is not enough for teachers and admin.",
              colour="#d3deec").pack(fill="x")
        body = tk.Frame(self.root, bg=PAPER, padx=14, pady=10)
        body.pack(fill="both", expand=True)
        self.who = label(body, "Waiting for a message...", 11)
        self.who.pack(fill="x")
        self.big = tk.Label(body, text="– – –", bg=PAPER, fg=NAVY, font=("Consolas", 34, "bold"))
        self.big.pack(pady=4)
        self.timer = tk.Label(body, bg=PAPER, fg=MUTED, font=("Segoe UI", 10))
        self.timer.pack()
        self.copy = button(body, "Copy code", self.copy_code, main=True)
        self.copy.configure(state="disabled")
        self.copy.pack(pady=8)
        self.tick()

    def tick(self):
        self.read_messages()
        if self.code:
            left = int(self.expires - time.time())
            if left > 0:
                self.timer.configure(text=f"Valid for {left // 60}:{left % 60:02d}, one use only",
                                     fg=MUTED)
            else:
                self.timer.configure(text="Expired: log in again for a new code", fg="#9c1c12")
        self.root.after(300, self.tick)

    def read_messages(self):
        try:
            if self.outbox.stat().st_size < self.position:
                self.position = 0  # the demo data was reset
            with open(self.outbox, "rb") as file:
                file.seek(self.position)
                new = file.read()
        except OSError:
            self.position = 0 if not self.outbox.exists() else self.position
            return
        complete = new[:new.rfind(b"\n") + 1]
        self.position += len(complete)
        for name, code in self.MESSAGE.findall(complete.decode("utf-8", "replace")):
            self.code, self.expires = code, time.time() + security.OTP_VALID_SECONDS
            self.who.configure(text=f"New message for {name}. Your code is:")
            self.big.configure(text=f"{code[:3]} {code[3:]}")
            self.copy.configure(state="normal", text="Copy code")

    def copy_code(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.code)
        self.copy.configure(text="Copied")


# ------------------------------------------------ pages of the client window

@dataclass
class Field:
    key: str
    label: str
    default: str = ""
    choices: tuple = ()
    kind: type = str
    secret: bool = False


@dataclass
class Result:
    kind: str                 # ok, refused or warning
    message: str
    rows: list = None         # shown as a table when given
    columns: dict = None
    log: str = ""             # longer text


@dataclass
class Item:
    """One button on the left: what it shows, what it asks for, what it does."""
    label: str
    why: str
    run: callable             # called with the field values, returns a Result
    fields: tuple = ()
    button: str = "Run"
    extra: bool = False       # listed under "More"


@dataclass
class Panel:
    """Buttons on the left; explanation, form and result on the right."""
    window: Window
    parent: tk.Frame
    items: list
    on_lost: callable = None  # called when the connection breaks
    entries: dict = field(default_factory=dict)

    def __post_init__(self):
        side = tk.Frame(self.parent, bg="#f0f3f8", padx=8, pady=8)
        side.pack(side="left", fill="y")
        self.main = tk.Frame(self.parent, bg=PAPER, padx=16, pady=10)
        self.main.pack(side="left", fill="both", expand=True)
        self.buttons = {}
        for item in sorted(self.items, key=lambda i: i.extra):
            if item.extra and not any(i.extra for i in self.buttons.values()):
                label(side, "More", colour=MUTED).pack(fill="x", pady=(6, 0))
            widget = button(side, item.label, lambda i=item: self.open(i))
            widget.configure(anchor="w", pady=2, bg="#f0f3f8")
            widget.pack(fill="x", pady=1)
            self.buttons[widget] = item
        self.busy = False
        self.open(self.items[0])

    def open(self, item):
        if self.busy:
            return
        self.item = item
        for widget, other in self.buttons.items():
            chosen = other is item
            widget.configure(bg=NAVY if chosen else "#f0f3f8", fg="white" if chosen else NAVY)
        for child in self.main.winfo_children():
            child.destroy()
        label(self.main, item.label, 14, True, NAVY).pack(fill="x")
        label(self.main, item.why, colour=MUTED).pack(fill="x", pady=(2, 8))
        form = tk.Frame(self.main, bg=PAPER)
        form.pack(fill="x")
        self.entries = {}
        for row, spec in enumerate(item.fields):
            tk.Label(form, text=spec.label, bg=PAPER, fg=INK).grid(
                row=row, column=0, sticky="w", pady=2)
            if spec.choices:
                entry = ttk.Combobox(form, values=spec.choices, width=30)
            else:
                entry = ttk.Entry(form, width=32, show="•" if spec.secret else "")
            entry.insert(0, spec.default)
            entry.grid(row=row, column=1, sticky="w", padx=10, pady=2)
            entry.bind("<Return>", lambda _event: self.run())
            self.entries[spec.key] = entry
        self.run_button = button(self.main, item.button, self.run, main=True)
        self.run_button.pack(anchor="w", pady=8)
        self.output = tk.Frame(self.main, bg=PAPER)
        self.output.pack(fill="both", expand=True)

    def run(self):
        if self.busy:
            return
        values = {}
        for spec in self.item.fields:
            text = self.entries[spec.key].get()
            try:
                values[spec.key] = spec.kind(text if spec.secret else text.strip())
            except ValueError:
                self.show(Result("refused", f"'{spec.label}' must be a number."))
                return
        self.busy = True
        self.run_button.configure(state="disabled")
        self.show(Result("busy", "Working..."))
        self.window.background(lambda: self.item.run(**values), self._done)

    def _done(self, result, error):
        self.busy = False
        if not self.main.winfo_exists():
            return
        self.run_button.configure(state="normal")
        if error and self.on_lost and isinstance(error, (OSError, ValueError)):
            self.on_lost(error)
        else:
            self.show(result or Result("refused", f"This did not work: {error}"))

    def show(self, result):
        self.result = result
        for child in self.output.winfo_children():
            child.destroy()
        background, colour = COLOURS[result.kind]
        label(self.output, result.message, 11, True, colour, bg=background,
              padx=10, pady=8).pack(fill="x", pady=(0, 8))
        if result.rows is not None:
            self._table(result.rows, result.columns)
        if result.log:
            frame, text = text_area(self.output, font=("Consolas", 10))
            text.configure(state="normal")
            text.insert("1.0", result.log)
            text.configure(state="disabled")
            frame.pack(fill="both", expand=True)

    def _table(self, rows, columns):
        frame = tk.Frame(self.output, bg=PAPER)
        frame.pack(fill="both", expand=True)
        table = ttk.Treeview(frame, columns=list(columns), show="headings", height=6)
        down = ttk.Scrollbar(frame, command=table.yview)
        across = ttk.Scrollbar(frame, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=down.set, xscrollcommand=across.set)
        across.pack(side="bottom", fill="x")
        down.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        measure = tkfont.nametofont("TkDefaultFont").measure
        for key, heading in columns.items():
            texts = [heading, *(str(row.get(key, "-")) for row in rows)]
            table.heading(key, text=heading, anchor="w")
            table.column(key, anchor="w", stretch=False,
                         width=min(420, max(map(measure, texts)) + 24))
        table.tag_configure("bad", background=COLOURS["refused"][0],
                            foreground=COLOURS["refused"][1])
        for row in rows:
            bad = {"TAMPERED", "DENIED", "FAILED", "INVALID"} & {str(v) for v in row.values()}
            table.insert("", "end", values=[row.get(key, "-") for key in columns],
                         tags=("bad",) if bad else ())


def sheet_path(folder, student):
    return folder / f"result_sheet_{re.sub(r'[^A-Za-z0-9_.]', '_', student)}.json"


def client_items(user, request, sheet_folder):
    """The menu of each role. `request` sends one request to the server."""
    role = user["role"]

    def ask(action, show, **values):
        reply = request(action, **values)
        if not reply["ok"]:
            return Result("refused", f"The server refused: {reply['error']}")
        return show(reply)

    def say(text):
        return lambda _reply: Result("ok", text)

    def rows(key, message, columns):
        return lambda reply: Result("ok", message, reply[key], columns)

    def results(student):
        def show(reply):
            bad = any(r["status"] == "TAMPERED" for r in reply["results"])
            state = "signed and final" if reply["signed"] else "provisional, not signed yet"
            text = (f"{reply['full_name']}, ID {reply['student_no']}. "
                    f"GPA {reply['gpa'] if reply['gpa'] is not None else '-'}, {state}.")
            if bad:
                text += " WARNING: a mark was changed outside the system and is not shown."
            return Result("warning" if bad else "ok", text, reply["results"],
                          {**RESULT_COLUMNS, "status": "Status"})
        return ask("view_results", show, student=student)

    def show_sheet(reply):
        sheet = reply["sheet"]
        payload = sheet["payload"]
        path = sheet_path(sheet_folder, payload["student"])
        path.write_text(json.dumps(sheet, indent=2), encoding="utf-8")
        return Result("ok", f"Signed by {payload['signed_by']}, GPA {payload['gpa']}. Saved as"
                      f" {path.name}. Test it under 'Attacker and checks' > 'Forge a result sheet'.",
                      payload["results"], RESULT_COLUMNS, f"RSA signature:\n{sheet['signature']}")

    def forbidden():
        return ask("audit_log", say("The server allowed it (this should not happen!)"))

    def integrity():
        def show(reply):
            names = reply["tampered"]
            if not names:
                return Result("ok", f"{reply['checked']} rows checked. No tampering found.")
            return Result("warning", f"{reply['checked']} rows checked. TAMPERED: {', '.join(names)}.")
        return ask("integrity_scan", show)

    def show_log(reply):
        entries = [{**e, "time": e["timestamp"][5:19].replace("T", " ")} for e in reply["entries"]]
        return Result("ok", "Newest entries first:", entries, {
            "time": "When (UTC)", "user": "User", "action": "Action", "target": "Target",
            "outcome": "Outcome", "detail": "Detail"})

    student = Field("student", "Student", "s.ahmed", STUDENTS)
    course = Field("course", "Course", "CS-301", COURSES)
    account = Field("username", "Username", "t.ali", ACCOUNTS)
    changes = {"when": "When (UTC)", "student": "Student", "old": "Old", "new": "New",
               "changed_by": "By", "reason": "Reason"}
    not_allowed = Item(
        "Try an admin action", "Sends an admin-only request (the audit log) straight to the server,"
        " as a modified client could. The server must refuse it, whatever the menu shows.",
        forbidden, button="Try to read the audit log")
    password = Item(
        "Change my password", "Stored only as a salted bcrypt hash.",
        lambda **v: ask("change_password", say("Password changed."), **v),
        (Field("old_password", "Current password", secret=True),
         Field("password", "New password (12+ characters)", secret=True)), "Change", extra=True)
    courses = Item(
        "Courses", "The courses this user may see.",
        lambda: ask("list_courses", rows("courses", "Your courses:", {
            "course": "Course", "title": "Title", "credit_hours": "Credit hours",
            "teacher": "Teacher"})), button="Show", extra=role == "admin")

    if role == "student":
        return [
            Item("My results", "The marks are encrypted in the database. The server decrypts them"
                 " only for you. Try another student's name (s.noor): it must be refused.",
                 results, (Field("student", "Student", user["username"], STUDENTS),), "Show results"),
            Item("My signed sheet", "A result sheet signed with the university's RSA key. It is"
                 " saved as a file that anyone can check with the public key.",
                 lambda: ask("get_sheet", show_sheet), button="Get and save"),
            not_allowed, courses, password]
    if role == "teacher":
        return [
            Item("Enter marks", "Teachers may change marks only in their own courses. Try the other"
                 " teacher's course too (MT-201 belongs to t.ali): it must be refused.",
                 lambda **v: ask("enter_marks", lambda r: Result(
                     "ok", f"Saved: total {r['result']['total']}, grade {r['result']['grade']}."
                     " Stored encrypted, and recorded in the change log."), **v),
                 (course, student, Field("assignment", "Assignment (0-20)", "18", kind=float),
                  Field("midterm", "Midterm (0-30)", "25", kind=float),
                  Field("final", "Final (0-50)", "41", kind=float),
                  Field("reason", "Reason for a change", "Recount")), "Save marks"),
            Item("Course results", "All marks of one of your courses.",
                 lambda course: ask("course_results", rows("results", f"Results of {course}:", {
                     "student": "Student", "full_name": "Name",
                     **{k: v for k, v in RESULT_COLUMNS.items()
                        if k not in ("course", "title", "credit_hours")}, "status": "Status"}),
                     course=course), (course,), "Show"),
            Item("Grade change log", "Who changed which mark, when and why.",
                 lambda course: ask("grade_changes", rows("changes", f"Changes in {course}:", changes),
                                    course=course), (course,), "Show"),
            not_allowed, courses, password]
    return [
        Item("Sign results", "The admin approves a student's results and signs them with the RSA"
             " private key. After that the marks are final.",
             lambda student: ask("sign_sheet", show_sheet, student=student),
             (student,), "Approve and sign"),
        Item("Integrity check", "Recalculates the hash of every result row. A mark changed directly"
             " in the database does not match and is reported.", integrity, button="Check all results"),
        Item("Audit log", "Every login, mark change, signature and refusal. Only the admin can read"
             " it. Red lines were refused or show tampering.",
             lambda: ask("audit_log", show_log), button="Show the log"),
        Item("Unlock a user", "Accounts lock for 5 minutes after 3 wrong codes or 5 wrong passwords."
             " The admin can unlock them earlier.",
             lambda username: ask("unlock_user", say(f"{username} may log in again."),
                                  username=username), (account,), "Unlock"),
        Item("Student results", "The admin may see every student's results, but not change them.",
             results, (student,), "Show results"),
        Item("Users", "All accounts. Student ID numbers are encrypted in the database.",
             lambda: ask("list_users", rows("users", "All users:", {
                 "username": "Username", "full_name": "Name", "role": "Role",
                 "student_no": "Student ID", "status": "Status"})), button="Show"),
        Item("Signed sheet", "Get a sheet that was signed earlier.",
             lambda student: ask("get_sheet", show_sheet, student=student),
             (student,), "Get and save", extra=True),
        Item("Reopen results", "Withdraws a signed sheet so that the teacher can correct marks.",
             lambda **v: ask("reopen_sheet", say("Reopened. Marks can be changed and signed again."),
                             **v), (student, Field("reason", "Reason", "Appeal")), "Reopen", extra=True),
        Item("Grade change log", "Who changed which mark, when and why.",
             lambda course: ask("grade_changes", rows("changes", f"Changes in {course}:", changes),
                                course=course), (course,), "Show", extra=True),
        Item("Create user", "The password is stored only as a salted bcrypt hash.",
             lambda **v: ask("create_user", say("User created."), **v),
             (Field("username", "Username"), Field("full_name", "Full name"),
              Field("role", "Role", "student", ("student", "teacher", "admin")),
              Field("student_no", "Student ID (students only)"),
              Field("password", "Password (12+ characters)", secret=True)), "Create", extra=True),
        Item("Enable / disable user", "A disabled user is logged out at once.",
             lambda username, state: ask("set_active", say(f"{username} is now {state}."),
                                         username=username, active=state == "enabled"),
             (account, Field("state", "New state", "disabled", ("enabled", "disabled"))),
             "Save", extra=True),
        Item("Reset a password", "Also ends the user's open sessions.",
             lambda **v: ask("reset_password", say("Password reset."), **v),
             (account, Field("password", "New password (12+ characters)", secret=True)),
             "Reset", extra=True),
        Item("Create course", "Each course belongs to one teacher.",
             lambda **v: ask("create_course", say("Course created."), **v),
             (Field("course", "Course code"), Field("title", "Title"),
              Field("credit_hours", "Credit hours (1-6)", "3", kind=int),
              Field("teacher", "Teacher", "t.khan", tuple(u[0] for u in DEMO_USERS
                                                         if u[2] == "teacher"))),
             "Create", extra=True),
        Item("Enrol student", "Adds a student to a course.",
             lambda **v: ask("enrol_student", say("Student enrolled."), **v),
             (student, course), "Enrol", extra=True),
        courses, password]


def attacker_items(data, connect, sheet_folder):
    """Attacks and checks that need no login."""
    database = data / "results.db"
    keys = data / "keys"

    def open_database():
        if not database.exists():
            raise RuntimeError("there is no database yet; start the server first")
        return closing(sqlite3.connect(database))

    def steal():
        with open_database() as conn:
            users = conn.execute("SELECT username, password_hash FROM users").fetchall()
            marks = conn.execute(
                "SELECT u.username, c.code, hex(r.marks_enc) FROM results r"
                " JOIN users u ON u.id = r.student_id JOIN courses c ON c.id = r.course_id"
                " ORDER BY u.username, c.code").fetchall()
        log = ("PASSWORDS: salted bcrypt hashes, which cannot be turned back\n"
               + "".join(f"  {name:9} {value}\n" for name, value in users)
               + "\nMARKS: AES-256-GCM ciphertext, unreadable without the key\n"
               + "".join(f"  {name:9} {code:7} {value[:48]}...\n" for name, code, value in marks))
        return Result("ok", "The file opened without any login, but the thief gets no password"
                      " and no mark.", log=log)

    def tamper(student, course):
        with open_database() as conn, conn:
            changed = conn.execute(
                "UPDATE results SET marks_enc = zeroblob(60)"
                " WHERE student_id = (SELECT id FROM users WHERE username = ?)"
                " AND course_id = (SELECT id FROM courses WHERE code = ?)",
                (student, course)).rowcount
        if not changed:
            return Result("refused", "There are no marks for this student and course.")
        return Result("warning", f"The marks of {student} in {course} were changed inside the file."
                      " Now log in as admin and run 'Integrity check'.")

    def inject(text):
        def rows(search):
            try:
                found = search(conn, text)
            except (sqlite3.Error, sqlite3.Warning) as exc:
                return f"  SQL error: {exc}\n"
            return "".join(f"  {r['student']:9} {r['course']:7} {r['marks']}\n" for r in found) \
                or "  (no rows)\n"
        with closing(lab.lab_database()) as conn:
            weak, safe = rows(lab.v1_vulnerable_search), rows(lab.v2_secure_search)
        log = ("V1, WEAK: the input is joined into the SQL text\n"
               f"  {lab.v1_search_sql(text)}\n\n  Result:\n{weak}\n"
               "V2, SAFE: the input is sent separately, as a parameter\n"
               "  SELECT student, course, marks FROM results WHERE student = ?\n\n"
               f"  Result:\n{safe}")
        leaked = weak.count("\n") > 1 and weak != safe
        return Result("warning" if leaked else "ok",
                      "V1 leaked every student's marks. V2 looked for a student with that strange"
                      " name and found nobody." if leaked else "Both versions gave the results below.",
                      log=log)

    def inject_login(username, password):
        connection = connect()
        try:
            reply = connection.request("login", username=username, password=password)
        finally:
            connection.close()
        if reply["ok"]:
            return Result("warning", "The server accepted this password.")
        return Result("ok", f"The attack failed. The server answered: {reply['error']}")

    def load_sheet(name):
        return json.loads((sheet_folder / Path(name).name).read_text(encoding="utf-8"),
                          object_pairs_hook=no_duplicates)

    def check_sheet(student):
        original = sheet_path(sheet_folder, student)
        if not original.exists():
            return Result("refused", f"There is no {original.name} yet. Log in as admin and sign"
                          f" {student}'s results first.")
        sheet = load_sheet(original.name)
        forged = copy.deepcopy(sheet)
        line = forged["payload"]["results"][0]
        before = line["final"]
        line["final"] = 50 if before != 50 else 0
        forged_path = original.with_name(original.stem + "_FORGED.json")
        forged_path.write_text(json.dumps(forged, indent=2), encoding="utf-8")
        public_key = security.load_public_key(keys / security.SIGNING_PUBLIC)
        table = []
        for path, mark in ((original, before), (forged_path, line["final"])):
            valid = security.verify_sheet(load_sheet(path.name), public_key)
            table.append({"file": path.name, "final": mark,
                          "signature": "VALID" if valid else "INVALID"})
        if table[0]["signature"] != "VALID":
            return Result("warning", "The saved sheet itself is not valid. It was changed, or it was"
                          " signed before the demo data was reset. Sign it again.", table,
                          {"file": "File", "final": "Final mark", "signature": "Signature"})
        return Result("ok", f"The final mark in {line['course']} was changed from {before} to"
                      f" {line['final']} in a copy. The original is VALID, the forged copy is INVALID.",
                      table, {"file": "File", "final": "Final mark", "signature": "Signature"})

    def run_demo():
        # pythonw has no output of its own, so use python.exe from the same folder.
        python = Path(sys.executable).with_name(
            Path(sys.executable).name.replace("pythonw", "python"))
        done = subprocess.run(
            [python, HERE / "demo.py"], capture_output=True, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, timeout=180,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        passed = done.stdout.count("[PASS]")
        return Result("ok" if done.returncode == 0 else "refused",
                      f"All {passed} checks passed." if done.returncode == 0
                      else "Some checks failed; see below.", log=done.stdout + done.stderr)

    return [
        Item("Steal the database", "A thief copies the database file and opens it directly. No login"
             " is needed, because the server's checks are skipped completely.",
             steal, button="Open the stolen file"),
        Item("Change a mark secretly", "An attacker with access to the file changes a mark without"
             " using the system. This changes the demo data; the course's teacher can enter the marks"
             " again to repair it.", tamper,
             (Field("student", "Student", "s.raza", STUDENTS),
              Field("course", "Course", "CS-301", COURSES)), "Change it in the file"),
        Item("Forge a result sheet", "Makes a copy of a signed sheet with one better mark, then"
             " checks both with the public key, as an employer would.", check_sheet,
             (Field("student", "Student", "s.ahmed", STUDENTS),), "Forge and check"),
        Item("SQL injection: search", "The same text is given to a weak and to a safe search, in a"
             " separate practice database. Try a normal name too, such as s.ahmed.",
             inject, (Field("text", "Student to search for", lab.PAYLOAD,
                            (lab.PAYLOAD, "s.ahmed")),), "Search with both"),
        Item("SQL injection: login", "The same attack on the login of the real server.",
             inject_login, (Field("username", "Username", "admin"),
                            Field("password", "Password", lab.PAYLOAD)), "Try to log in"),
        Item("Run all checks", "Tests every topic automatically on a separate copy of the demo data."
             " This takes a few seconds.", run_demo, button="Run"),
    ]


class ClientWindow(Window):
    def __init__(self, data, port, geometry=None, sheet_folder=HERE):
        super().__init__("CLIENT - Secure Student Result System", geometry)
        self.data, self.port, self.sheet_folder = data, port, sheet_folder
        self.connection = None
        tabs = ttk.Notebook(self.root)
        tabs.pack(fill="both", expand=True)
        self.tab = tk.Frame(tabs, bg=PAPER)
        attacker = tk.Frame(tabs, bg=PAPER)
        tabs.add(self.tab, text="Client: log in as a user")
        tabs.add(attacker, text="Attacker and checks")
        self.tabs = tabs
        self.attacker = Panel(self, attacker, attacker_items(data, self.connect, sheet_folder))
        self.login_page()

    def connect(self):
        certificate = self.data / "keys" / security.TLS_CERT
        if not certificate.exists():
            raise ConnectionError("the server has not been started yet")
        try:
            return Connection("127.0.0.1", self.port, certificate)
        except (ConnectionRefusedError, TimeoutError):
            raise ConnectionError("the server is not running. Press 'Start server' in the"
                                  " Server window") from None

    def disconnect(self):
        if self.connection:
            self.connection.close()
            self.connection = None

    def _page(self):
        for child in self.tab.winfo_children():
            child.destroy()
        page = tk.Frame(self.tab, bg=PAPER, padx=28, pady=20)
        page.pack(fill="both", expand=True)
        return page

    def _message(self, page, kind, text):
        if text:
            background, colour = COLOURS[kind]
            label(page, text, 11, True, colour, bg=background, padx=10, pady=8).pack(
                fill="x", pady=(0, 10))

    def _form_button(self, page, text, command):
        self.submit = button(page, text, command, main=True)
        self.submit.pack(anchor="w", pady=12)

    # login
    def login_page(self, kind="busy", message="", username="", password=""):
        self.panel = None
        page = self._page()
        label(page, "Log in", 18, True, NAVY).pack(fill="x")
        label(page, "The username and password travel to the server encrypted with TLS.",
              colour=MUTED).pack(fill="x", pady=(0, 12))
        self._message(page, kind, message)
        label(page, "Choose a demo account to fill in the form, or type your own:").pack(fill="x")
        names = [f"{u[0]}   ({u[2]}, {u[1]})" for u in DEMO_USERS]
        self.account = ttk.Combobox(page, values=names, state="readonly", width=44)
        self.account.pack(anchor="w", pady=(2, 12))
        self.account.bind("<<ComboboxSelected>>", lambda _e: self._fill(self.account.current()))
        label(page, "Username").pack(fill="x")
        self.username = ttk.Entry(page, width=36)
        self.username.insert(0, username)
        self.username.pack(anchor="w", pady=(0, 6))
        label(page, "Password").pack(fill="x")
        self.password = ttk.Entry(page, width=36, show="•")
        self.password.insert(0, password)
        self.password.pack(anchor="w")
        for entry in (self.username, self.password):
            entry.bind("<Return>", lambda _e: self.log_in())
        self._form_button(page, "Log in", self.log_in)

    def _fill(self, index):
        for entry, value in ((self.username, DEMO_USERS[index][0]), (self.password, DEMO_USERS[index][3])):
            entry.delete(0, "end")
            entry.insert(0, value)

    def log_in(self):
        if str(self.submit["state"]) == "disabled":
            return
        username, password = self.username.get().strip(), self.password.get()
        self.submit.configure(state="disabled", text="Checking...")

        def work():
            self.disconnect()
            self.connection = self.connect()
            return self.connection.request("login", username=username, password=password)
        self.background(work, lambda reply, error: self._answered(reply, error, username))

    def _answered(self, reply, error, username=""):
        if error:
            self.lost(error)
        elif reply.get("otp_required"):
            self.code_page()
        elif reply["ok"]:
            self.menu_page(reply)
        elif reply.get("login_again", True):
            self.disconnect()
            self.login_page("refused", f"The server refused: {reply['error']}", username)
        else:
            self.code_page("refused", reply["error"])

    # one-time code
    def code_page(self, kind="ok", message="Password correct. One more step for staff accounts."):
        page = self._page()
        label(page, "Enter the one-time code", 18, True, NAVY).pack(fill="x")
        label(page, "The server sent a 6-digit code to the Phone window. It works once, for"
              " 3 minutes. After 3 wrong codes the account is locked.",
              colour=MUTED).pack(fill="x", pady=(0, 12))
        self._message(page, kind, message)
        self.code = ttk.Entry(page, width=12, font=("Consolas", 18))
        self.code.pack(anchor="w")
        self.code.bind("<Return>", lambda _e: self.send_code())
        self.code.focus_set()
        self._form_button(page, "Confirm code", self.send_code)
        button(page, "Back to login", self._cancel).pack(anchor="w")

    def _cancel(self):
        self.disconnect()
        self.login_page()

    def send_code(self):
        if str(self.submit["state"]) == "disabled":
            return
        code = self.code.get().replace(" ", "")
        self.submit.configure(state="disabled", text="Checking...")
        self.background(lambda: self.connection.request("otp", code=code), self._answered)

    # after login
    def menu_page(self, user):
        for child in self.tab.winfo_children():
            child.destroy()
        top = tk.Frame(self.tab, bg=NAVY, padx=14, pady=8)
        top.pack(fill="x")
        button(top, "Log out", self.log_out).pack(side="right")
        label(top, f"{user['full_name']}  ({user['role']}: {user['username']})", 13, True,
              "white").pack(side="left", fill="x", expand=True)
        body = tk.Frame(self.tab, bg=PAPER)
        body.pack(fill="both", expand=True)
        items = client_items(user, self.connection.request, self.sheet_folder)
        self.panel = Panel(self, body, items, on_lost=self.lost)

    def log_out(self):
        if self.panel.busy:
            return
        connection, self.connection = self.connection, None

        def work():
            try:
                connection.request("logout")
            finally:
                connection.close()
        self.background(work, lambda _reply, _error: None)
        self.login_page("ok", "You are logged out.")

    def lost(self, error):
        self.disconnect()
        self.login_page("refused", f"No connection: {str(error).rstrip('.')}.")


# ----------------------------------------------------------------- launcher

def open_all(arguments):
    """Start three separate programs, placed side by side on the screen."""
    root = tk.Tk()
    root.withdraw()
    width, height = root.winfo_screenwidth(), root.winfo_screenheight() - 60  # taskbar
    root.destroy()
    left, title = int(width * 0.42), 40
    server_height = int(height * 0.6)
    places = {
        "server": f"{left - 16}x{server_height - title}+0+0",
        "phone": f"{left - 16}x{height - server_height - title}+0+{server_height}",
        "client": f"{width - left - 16}x{height - title}+{left}+0",
    }
    for name, place in places.items():
        subprocess.Popen([sys.executable, Path(__file__).resolve(), name,
                          "--geometry", place, *arguments])


def main():
    parser = argparse.ArgumentParser(description="Windows for the demonstration")
    parser.add_argument("window", nargs="?", choices=["server", "phone", "client"])
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--port", type=int, default=TLS_PORT)
    parser.add_argument("--geometry", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.name == "nt":
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled screens
    if args.window is None:
        open_all(["--data", str(args.data.resolve()), "--port", str(args.port)])
    elif args.window == "server":
        ServerWindow(args.data, args.port, args.geometry).root.mainloop()
    elif args.window == "phone":
        PhoneWindow(args.data, args.geometry).root.mainloop()
    else:
        ClientWindow(args.data, args.port, args.geometry).root.mainloop()


if __name__ == "__main__":
    main()
