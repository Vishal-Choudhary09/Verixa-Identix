import os
import sqlite3
import tempfile
import unittest
from contextlib import closing

import app as app_module
from werkzeug.security import check_password_hash


class AdminStudentManagementTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = app_module.DB_PATH
        self.original_upload_folder = app_module.UPLOAD_FOLDER
        self.original_schema_ready = app_module._SCHEMA_COLUMNS_READY
        self.original_testing = app_module.app.config["TESTING"]

        app_module.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        app_module.UPLOAD_FOLDER = os.path.join(
            self.temp_dir.name,
            "uploads",
        )
        app_module._SCHEMA_COLUMNS_READY = False
        app_module.app.config["TESTING"] = True
        os.makedirs(app_module.UPLOAD_FOLDER)

        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            conn.executescript(
                """
                CREATE TABLE students (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usn TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    father_name TEXT,
                    dob TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    course TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    year TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE'
                );
                CREATE TABLE verifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    student_id INTEGER NOT NULL,
                    FOREIGN KEY(student_id) REFERENCES students(id)
                        ON DELETE CASCADE
                );
                CREATE TABLE documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    verification_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    FOREIGN KEY(verification_id) REFERENCES verifications(id)
                        ON DELETE CASCADE
                );
                """
            )
            conn.commit()

        self.client = app_module.app.test_client()
        with self.client.session_transaction() as session:
            session["admin_id"] = 1

    def tearDown(self):
        app_module.DB_PATH = self.original_db_path
        app_module.UPLOAD_FOLDER = self.original_upload_folder
        app_module._SCHEMA_COLUMNS_READY = self.original_schema_ready
        app_module.app.config["TESTING"] = self.original_testing
        self.temp_dir.cleanup()

    def csrf_token(self):
        self.client.get("/admin/students/add")
        with self.client.session_transaction() as session:
            return session["admin_student_form_token"]

    def student_data(self):
        return {
            "csrf_token": self.csrf_token(),
            "usn": "3BR25CS410",
            "name": "Student Example",
            "father_name": "Parent Example",
            "dob": "2005-04-11",
            "email": "student@example.com",
            "phone": "9876543210",
            "course": "B.E.",
            "branch": "Computer Science",
            "year": "3rd Year",
            "password": "securepass123",
        }

    def test_student_registration_is_admin_only(self):
        with self.client.session_transaction() as session:
            session.clear()

        response = self.client.get("/admin/students/add")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login", response.headers["Location"])

    def test_admin_nav_shows_student_registration_actions(self):
        response = self.client.get("/admin/students/add")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"STUDENT REGISTRATION", response.data)
        self.assertIn(b"Add Student", response.data)
        self.assertIn(b"Delete Student", response.data)

    def test_admin_can_add_student_with_hashed_password_and_father_name(self):
        response = self.client.post(
            "/admin/students/add",
            data=self.student_data(),
        )

        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            student = conn.execute(
                """
                SELECT name, father_name, password_hash
                FROM students
                WHERE usn = ?
                """,
                ("3BR25CS410",),
            ).fetchone()

        self.assertEqual(student[0], "Student Example")
        self.assertEqual(student[1], "Parent Example")
        self.assertTrue(
            check_password_hash(student[2], "securepass123")
        )
        self.assertNotEqual(student[2], "securepass123")

    def test_student_registration_rejects_duplicate_usn(self):
        self.client.post(
            "/admin/students/add",
            data=self.student_data(),
        )
        response = self.client.post(
            "/admin/students/add",
            data=self.student_data(),
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"A student with this USN already exists.",
            response.data,
        )
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM students WHERE usn = ?",
                ("3BR25CS410",),
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_delete_requires_usn_confirmation_and_removes_student_files(self):
        filename = "stored-document.pdf"
        file_path = os.path.join(app_module.UPLOAD_FOLDER, filename)
        with open(file_path, "wb") as uploaded_file:
            uploaded_file.write(b"test upload")

        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                """
                INSERT INTO students (
                    usn, name, father_name, dob, email, phone,
                    course, branch, year, password_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "3BR25CS410",
                    "Student Example",
                    "Parent Example",
                    "2005-04-11",
                    "student@example.com",
                    "9876543210",
                    "B.E.",
                    "Computer Science",
                    "3rd Year",
                    "hash",
                ),
            )
            conn.execute(
                "INSERT INTO verifications (student_id) VALUES (1)"
            )
            conn.execute(
                """
                INSERT INTO documents (verification_id, filename)
                VALUES (1, ?)
                """,
                (filename,),
            )
            conn.commit()

        form_data = {
            "csrf_token": self.csrf_token(),
            "usn": "3BR25CS410",
            "confirm_usn": "WRONG",
        }
        rejected = self.client.post(
            "/admin/students/delete",
            data=form_data,
        )
        self.assertEqual(rejected.status_code, 200)
        self.assertTrue(os.path.exists(file_path))

        form_data["confirm_usn"] = "3BR25CS410"
        deleted = self.client.post(
            "/admin/students/delete",
            data=form_data,
        )

        self.assertEqual(deleted.status_code, 302)
        self.assertFalse(os.path.exists(file_path))
        with closing(sqlite3.connect(app_module.DB_PATH)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM students"
            ).fetchone()[0]
        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main()
