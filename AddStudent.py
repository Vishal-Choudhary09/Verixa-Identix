import os
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secureverify.db")

usn = input("USN: ").strip().upper()
father_name = input("Father name: ").strip()
if not father_name:
    raise SystemExit("Father name is required.")

conn = sqlite3.connect(DB_PATH)
try:
    columns = {
        row[1]
        for row in conn.execute("PRAGMA table_info(students)")
    }
    if "father_name" not in columns:
        conn.execute(
            "ALTER TABLE students ADD COLUMN father_name TEXT"
        )

    exists = conn.execute(
        "SELECT 1 FROM students WHERE usn = ?",
        (usn,),
    ).fetchone()

    if exists:
        conn.execute(
            "UPDATE students SET father_name = ? WHERE usn = ?",
            (father_name, usn),
        )
        conn.commit()
        print(f"Father name for {usn} updated.")
    else:
        name = input("Name: ").strip()
        dob = input("Date of birth (YYYY-MM-DD): ").strip()
        email = input("Email: ").strip()
        phone = input("Phone: ").strip()
        course = input("Course: ").strip()
        branch = input("Branch: ").strip()
        year = input("Year: ").strip()
        password = getpass("Password: ")

        conn.execute(
            """
            INSERT INTO students
                (
                    usn, name, father_name, dob, email, phone, course,
                    branch, year, password_hash
                )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                usn,
                name,
                father_name,
                dob,
                email,
                phone,
                course,
                branch,
                year,
                generate_password_hash(password),
            ),
        )
        conn.commit()
        print(f"Student {usn} added.")
finally:
    conn.close()