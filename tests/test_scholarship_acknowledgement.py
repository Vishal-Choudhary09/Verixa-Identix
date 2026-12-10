import io
import os
import sqlite3
import tempfile
import unittest

import pymupdf
from werkzeug.datastructures import FileStorage

import app as app_module
from app import _validate_scholarship_acknowledgement


def make_pdf(text):
    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), text)
    pdf_data = document.tobytes()
    document.close()
    return pdf_data


class ScholarshipAcknowledgementTests(unittest.TestCase):
    student = {
        "name": "H Mallikarjuna",
        "father_name": "H Ramappa",
    }

    def upload(self, text):
        return FileStorage(
            stream=io.BytesIO(make_pdf(text)),
            filename="acknowledgement.pdf",
        )

    def valid_acknowledgement(self):
        return self.upload(
            "State Scholarship Portal\n"
            "State Scholarship Portal (Post Matric) "
            "Acknowledgement-2026-27\n"
            "Student ID\n"
            "22230112928\n"
            "Student Name\n"
            "H Mallikarjuna\n"
            "Father Name / Mother Name\n"
            "H RAMAPPA / PARVATHI"
        )

    def test_accepts_matching_ssp_id_student_and_father_names(self):
        acknowledgement = self.valid_acknowledgement()

        result, error = _validate_scholarship_acknowledgement(
            acknowledgement,
            "22230112928",
            self.student,
        )

        self.assertIsNone(error)
        self.assertEqual(result["name"], "H Mallikarjuna")
        self.assertEqual(result["father_name"], "H RAMAPPA")
        self.assertEqual(result["comparisons"]["ssp_id"], "MATCH")
        self.assertEqual(
            result["comparisons"]["name"]["student_record"],
            "MATCH",
        )
        self.assertEqual(
            result["comparisons"]["father_name"]["student_record"],
            "MATCH",
        )

    def test_rejects_non_ssp_pdf(self):
        acknowledgement = self.upload("Student ID 22230112928")

        result, error = _validate_scholarship_acknowledgement(
            acknowledgement,
            "22230112928",
            self.student,
        )

        self.assertIsNone(result)
        self.assertIn("State Scholarship Portal", error)

    def test_rejects_mismatched_ssp_id(self):
        result, error = _validate_scholarship_acknowledgement(
            self.valid_acknowledgement(),
            "22230112929",
            self.student,
        )

        self.assertEqual(result["comparisons"]["ssp_id"], "MISMATCH")
        self.assertIn("SSP ID", error)

    def test_rejects_student_name_mismatch(self):
        student = dict(self.student, name="Different Student")
        result, error = _validate_scholarship_acknowledgement(
            self.valid_acknowledgement(),
            "22230112928",
            student,
        )

        self.assertEqual(
            result["comparisons"]["name"]["student_record"],
            "MISMATCH",
        )
        self.assertIn("student name", error)

    def test_rejects_father_name_mismatch(self):
        student = dict(self.student, father_name="Different Father")
        result, error = _validate_scholarship_acknowledgement(
            self.valid_acknowledgement(),
            "22230112928",
            student,
        )

        self.assertEqual(
            result["comparisons"]["father_name"]["student_record"],
            "MISMATCH",
        )
        self.assertIn("father name", error)

    def test_requires_father_name_in_student_record(self):
        student = dict(self.student, father_name=None)
        result, error = _validate_scholarship_acknowledgement(
            self.valid_acknowledgement(),
            "22230112928",
            student,
        )

        self.assertEqual(
            result["comparisons"]["father_name"]["student_record"],
            "NOT_AVAILABLE",
        )
        self.assertIn("not recorded", error)

    def test_rejects_non_pdf_upload(self):
        acknowledgement = FileStorage(
            stream=io.BytesIO(b"image"),
            filename="acknowledgement.jpg",
        )

        result, error = _validate_scholarship_acknowledgement(
            acknowledgement,
            "22230112928",
            self.student,
        )

        self.assertIsNone(result)
        self.assertIn("must be a PDF", error)

    def test_rejects_malformed_pdf(self):
        acknowledgement = FileStorage(
            stream=io.BytesIO(b"not a pdf"),
            filename="acknowledgement.pdf",
        )

        result, error = _validate_scholarship_acknowledgement(
            acknowledgement,
            "22230112928",
            self.student,
        )

        self.assertIsNone(result)
        self.assertIn("valid, readable", error)

    def test_submission_displays_saved_match_results(self):
        original_db_path = app_module.DB_PATH
        original_upload_folder = app_module.UPLOAD_FOLDER
        original_schema_ready = app_module._SCHEMA_COLUMNS_READY

        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                app_module.DB_PATH = os.path.join(temp_dir, "test.db")
                app_module.UPLOAD_FOLDER = os.path.join(temp_dir, "uploads")
                os.makedirs(app_module.UPLOAD_FOLDER)

                conn = sqlite3.connect(app_module.DB_PATH)
                conn.executescript(
                    """
                    CREATE TABLE students (
                        id INTEGER PRIMARY KEY,
                        usn TEXT,
                        name TEXT,
                        father_name TEXT,
                        dob TEXT,
                        phone TEXT
                    );
                    CREATE TABLE verifications (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        student_id INTEGER,
                        verification_id TEXT,
                        purpose TEXT,
                        status TEXT,
                        admin_message TEXT,
                        ocr_name TEXT,
                        ocr_usn TEXT,
                        match_status TEXT,
                        submitted_at TEXT,
                        reviewed_at TEXT,
                        reviewed_by INTEGER,
                        updated_at TEXT
                    );
                    CREATE TABLE scholarship_details (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        verification_id INTEGER,
                        name TEXT,
                        usn TEXT,
                        ssp_id TEXT,
                        mobile TEXT,
                        nsp_otr TEXT
                    );
                    CREATE TABLE documents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        verification_id INTEGER,
                        doc_type TEXT,
                        filename TEXT,
                        original_name TEXT
                    );
                    CREATE TABLE audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        verification_id INTEGER,
                        action TEXT,
                        details TEXT,
                        created_at TEXT
                    );
                    INSERT INTO students
                        (id, usn, name, father_name, dob, phone)
                    VALUES
                        (1, '3BR25CS411', 'H Mallikarjuna', 'H Ramappa',
                         '2006-09-07', '9999999999');
                    """
                )
                conn.commit()
                conn.close()

                app_module._SCHEMA_COLUMNS_READY = False
                with app_module.app.test_client() as client:
                    with client.session_transaction() as session:
                        session["student_id"] = 1

                    response = client.post(
                        "/student/verification",
                        data={
                            "purpose": "SCHOLARSHIP",
                            "name": "H Mallikarjuna",
                            "usn": "3BR25CS411",
                            "ssp_id": "22230112928",
                            "mobile": "9999999999",
                            "nsp_otr": "OTR123",
                            "acknowledgement": (
                                io.BytesIO(make_pdf(
                                    "State Scholarship Portal (Post Matric) "
                                    "Acknowledgement-2026-27\n"
                                    "Student ID 22230112928\n"
                                    "Student Name H Mallikarjuna\n"
                                    "Father Name / Mother Name "
                                    "H RAMAPPA / PARVATHI"
                                )),
                                "acknowledgement.pdf",
                            ),
                        },
                        follow_redirects=True,
                    )

                self.assertEqual(response.status_code, 200)
                page = response.get_data(as_text=True)
                self.assertIn("Entered SSP ID:", page)
                self.assertIn("H Mallikarjuna", page)
                self.assertIn("H RAMAPPA", page)
                self.assertIn("Student record:", page)
                self.assertIn("Match", page)

                dashboard = client.get("/student/dashboard")
                self.assertEqual(dashboard.status_code, 200)
                self.assertIn(
                    "H Ramappa",
                    dashboard.get_data(as_text=True),
                )
        finally:
            app_module.DB_PATH = original_db_path
            app_module.UPLOAD_FOLDER = original_upload_folder
            app_module._SCHEMA_COLUMNS_READY = original_schema_ready


if __name__ == "__main__":
    unittest.main()
