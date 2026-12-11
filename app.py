import os
import sqlite3
import uuid
import json
import time
import threading
import re

from datetime import datetime, timedelta

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    send_from_directory,
    Response,
    stream_with_context
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)
from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from markcard_ocr import is_valid_markcard, read_markcard, read_student_id


# =========================================================
# PATHS
# =========================================================

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

DB_PATH = os.path.join(
    "/tmp" if os.getenv("VERCEL") else BASE_DIR,
    "secureverify.db"
)


def _load_local_environment():
    env_path = os.path.join(BASE_DIR, ".env.local")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as env_file:
            for line in env_file:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key not in os.environ:
                    os.environ[key] = value.strip().strip('"').strip("'")


_load_local_environment()

DATABASE_URL = (
    os.getenv("DATABASE_URL")
    or os.getenv("POSTGRES_URL")
)

UPLOAD_FOLDER = os.path.join(
    "/tmp" if os.getenv("VERCEL") else BASE_DIR,
    "uploads"
)


# Render and local startups should have a usable database even when
# secureverify.db is absent on a fresh deployment.
if not DATABASE_URL and not os.path.exists(DB_PATH):
    from setup_database import create_database

    create_database(DB_PATH, UPLOAD_FOLDER)


# =========================================================
# FLASK
# =========================================================

app = Flask(__name__)

app.secret_key = (
    "secureverify-college-project-secret-key"
)

# Keep the session alive until logout.
app.permanent_session_lifetime = timedelta(
    days=30
)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

app.config["MAX_CONTENT_LENGTH"] = (
    2 * 1024 * 1024
)

MAX_UPLOAD_REQUEST_SIZE = 2 * 1024 * 1024

os.makedirs(
    UPLOAD_FOLDER,
    exist_ok=True
)


@app.errorhandler(RequestEntityTooLarge)
def handle_request_too_large(_error):
    return (
        "The upload is too large. Keep the complete request below 2 MB.",
        413
    )


# =========================================================
# DATABASE
# =========================================================

_OCR_SCHEMA_LOCK = threading.Lock()
_OCR_SCHEMA_READY = False
_STUDENT_SCHEMA_LOCK = threading.Lock()
_STUDENT_SCHEMA_READY = False


def _ensure_student_parent_name_column(conn):
    global _STUDENT_SCHEMA_READY

    if _STUDENT_SCHEMA_READY:
        return

    with _STUDENT_SCHEMA_LOCK:
        if _STUDENT_SCHEMA_READY:
            return

        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(students)")
        }
        if "parent_name" not in columns:
            conn.execute(
                "ALTER TABLE students ADD COLUMN parent_name TEXT NOT NULL DEFAULT ''"
            )
            conn.commit()

        _STUDENT_SCHEMA_READY = True


def _ensure_document_ocr_column(conn):
    global _OCR_SCHEMA_READY

    if _OCR_SCHEMA_READY:
        return

    with _OCR_SCHEMA_LOCK:
        if _OCR_SCHEMA_READY:
            return

        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(documents)")
        }
        if not columns:
            return

        if "ocr_result" not in columns:
            conn.execute(
                "ALTER TABLE documents ADD COLUMN ocr_result TEXT"
            )
            conn.commit()

        if "file_data" not in columns:
            conn.execute(
                "ALTER TABLE documents ADD COLUMN file_data BLOB"
            )
            conn.commit()

        _OCR_SCHEMA_READY = True


def get_db():

    if DATABASE_URL:
        from database import (
            connect_postgres,
            ensure_postgres_schema,
        )

        ensure_postgres_schema(DATABASE_URL)
        return connect_postgres(DATABASE_URL)

    conn = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    conn.row_factory = sqlite3.Row

    conn.execute(
        "PRAGMA foreign_keys = ON"
    )

    conn.execute(
        "PRAGMA busy_timeout = 30000"
    )

    _ensure_document_ocr_column(conn)
    _ensure_student_parent_name_column(conn)

    return conn


# =========================================================
# HELPERS
# =========================================================

def current_time():

    return datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def student_logged_in():

    return "student_id" in session


def admin_logged_in():

    return "admin_id" in session


def generate_verification_id(
    usn,
    dob
):

    usn = (
        usn
        .strip()
        .upper()
    )

    last_three = usn[-3:]

    try:

        dob_date = datetime.strptime(
            dob,
            "%Y-%m-%d"
        )

        return (
            f"{last_three}-"
            f"{dob_date.strftime('%d-%m-%y')}"
        )

    except ValueError:

        return last_three


ALLOWED_EXTENSIONS = {
    "pdf",
    "png",
    "jpg",
    "jpeg"
}


def allowed_file(filename):

    if not filename:
        return False

    if "." not in filename:
        return False

    extension = (
        filename
        .rsplit(".", 1)[1]
        .lower()
    )

    return extension in ALLOWED_EXTENSIONS


def _extract_scholarship_student_id(file_storage):
    """Extract and validate the Karnataka SSP acknowledgement identity."""
    if not file_storage or not file_storage.filename:
        return {
            "valid": False,
            "student_id": None,
            "error": "Scholarship acknowledgement is required.",
        }

    extension = file_storage.filename.rsplit(".", 1)[-1].lower()
    if extension != "pdf":
        return {
            "valid": False,
            "student_id": None,
            "error": "Acknowledgement must be a PDF.",
        }

    try:
        file_storage.stream.seek(0)
        pdf_data = file_storage.stream.read()
        file_storage.stream.seek(0)
    except Exception:
        return {
            "valid": False,
            "student_id": None,
            "error": "The acknowledgement PDF could not be read.",
        }

    if not pdf_data.startswith(b"%PDF-"):
        return {
            "valid": False,
            "student_id": None,
            "error": "The uploaded file is not a valid PDF.",
        }

    text = ""
    try:
        import pymupdf

        with pymupdf.open(stream=pdf_data, filetype="pdf") as document:
            text = "\n".join(
                page.get_text("text")
                for page in document
            )
    except ImportError:
        return {
            "valid": False,
            "student_id": None,
            "error": "PDF verification dependencies are unavailable.",
        }
    except Exception:
        return {
            "valid": False,
            "student_id": None,
            "error": "The acknowledgement PDF could not be read.",
        }

    normalized_text = re.sub(r"\s+", " ", text)
    is_ssp_document = (
        "STATE SCHOLARSHIP PORTAL" in normalized_text.upper()
        or "STUDENT ACKNOWLEDGEMENT" in normalized_text.upper()
        or "ssp.postmatric.karnataka.gov.in" in normalized_text.lower()
    )

    student_id_match = re.search(
        r"\bStudent\s*ID\b\s*(?:[:\-]\s*)?([0-9]{6,20})",
        normalized_text,
        re.IGNORECASE,
    )

    if not student_id_match:
        # OCR only as a fallback for image-only acknowledgement PDFs.
        try:
            from markcard_ocr import _ocr_pdf_pages

            ocr_text = _ocr_pdf_pages(pdf_data)
            normalized_text = re.sub(r"\s+", " ", text + "\n" + ocr_text)
            is_ssp_document = is_ssp_document or (
                "STATE SCHOLARSHIP PORTAL" in normalized_text.upper()
                or "STUDENT ACKNOWLEDGEMENT" in normalized_text.upper()
                or "ssp.postmatric.karnataka.gov.in" in normalized_text.lower()
            )
            student_id_match = re.search(
                r"\bStudent\s*ID\b\s*(?:[:\-]\s*)?([0-9]{6,20})",
                normalized_text,
                re.IGNORECASE,
            )
        except Exception:
            pass

    if not is_ssp_document:
        return {
            "valid": False,
            "student_id": None,
            "error": "Upload a valid Karnataka State Scholarship Portal acknowledgement PDF.",
        }

    if not student_id_match:
        return {
            "valid": False,
            "student_id": None,
            "error": "The PDF is valid, but its Student ID could not be read.",
        }

    return {
        "valid": True,
        "student_id": student_id_match.group(1),
        "error": None,
    }


def validate_scholarship_acknowledgement(file_storage, entered_ssp_id):
    """Validate SSP acknowledgement type and exact entered Student ID match."""
    result = _extract_scholarship_student_id(file_storage)
    if not result["valid"]:
        return result

    expected_ssp_id = "".join(
        character
        for character in str(entered_ssp_id or "")
        if character.isdigit()
    )
    pdf_ssp_id = result["student_id"]

    if not expected_ssp_id or expected_ssp_id != pdf_ssp_id:
        return {
            "valid": False,
            "student_id": pdf_ssp_id,
            "error": (
                "The entered SSP ID does not match the Student ID "
                "in the uploaded acknowledgement PDF."
            ),
        }

    return {
        "valid": True,
        "student_id": pdf_ssp_id,
        "error": None,
    }


_validate_scholarship_acknowledgement = validate_scholarship_acknowledgement
_extract_scholarship_ssp_id = _extract_scholarship_student_id


def _normalize_comparison_value(value):
    return "".join(
        character.casefold()
        for character in str(value or "")
        if character.isalnum()
    )


def _ocr_comparison_status(expected, detected):
    if not detected:
        return "NOT_DETECTED"

    return (
        "MATCH"
        if _normalize_comparison_value(expected)
        == _normalize_comparison_value(detected)
        else "MISMATCH"
    )


def _identity_comparisons(ocr_result, student, submitted):
    return {
        "name": {
            "student_record": _ocr_comparison_status(
                student["name"],
                ocr_result.get("name"),
            ),
            "application": _ocr_comparison_status(
                submitted["name"],
                ocr_result.get("name"),
            ),
        },
        "usn": {
            "student_record": _ocr_comparison_status(
                student["usn"],
                ocr_result.get("usn"),
            ),
            "application": _ocr_comparison_status(
                submitted["usn"],
                ocr_result.get("usn"),
            ),
        },
    }


def _markcard_comparisons(ocr_result, student, submitted):
    comparisons = _identity_comparisons(ocr_result, student, submitted)

    try:
        student_parent_name = student["parent_name"]
    except (KeyError, IndexError, TypeError):
        student_parent_name = None

    comparisons["father_name"] = {
        "student_record": _ocr_comparison_status(
            student_parent_name,
            ocr_result.get("father_name"),
        ),
        "application": _ocr_comparison_status(
            submitted["parent_name"],
            ocr_result.get("father_name"),
        ),
    }
    return comparisons


def _identity_matches(comparisons):
    return not any(
        comparisons[field][source] != "MATCH"
        for field in ("name", "usn")
        for source in ("student_record", "application")
    )


def _markcard_identity_matches(comparisons):
    return (
        _identity_matches(comparisons)
        and comparisons["father_name"]["student_record"] != "MISMATCH"
        and comparisons["father_name"]["application"] != "MISMATCH"
    )


# =========================================================
# HOME
# =========================================================

@app.route("/health")
def health_check():

    db = get_db()
    db.execute("SELECT 1")
    db.close()

    return "OK", 200


@app.route("/")
def index():

    return render_template(
        "index.html"
    )


# =========================================================
# STUDENT LOGIN
# =========================================================

@app.route(
    "/student/login",
    methods=["GET", "POST"]
)
def student_login():

    if student_logged_in():

        return redirect(
            url_for("student_dashboard")
        )

    error = None

    if request.method == "POST":

        usn = (
            request.form
            .get("usn", "")
            .strip()
            .upper()
        )

        password = request.form.get(
            "password",
            ""
        )

        db = get_db()

        student = db.execute(
            """
            SELECT *
            FROM students
            WHERE usn = ?
            """,
            (usn,)
        ).fetchone()

        db.close()

        if (
            student
            and check_password_hash(
                student["password_hash"],
                password
            )
        ):
            if student["status"] == "PENDING":
                error = "Your registration is awaiting admin approval."
                db.close()
                return render_template(
                    "student_login.html",
                    error=error
                )

            if student["status"] == "REJECTED":
                error = "Your registration was rejected. Contact the administrator."
                db.close()
                return render_template(
                    "student_login.html",
                    error=error
                )

            if student["status"] != "ACTIVE":
                error = "Your student account is not active."
                db.close()
                return render_template(
                    "student_login.html",
                    error=error
                )

            # IMPORTANT:
            # Do NOT session.clear().
            # This preserves an admin login in another tab.

            session.permanent = True

            session["student_id"] = (
                student["id"]
            )

            return redirect(
                url_for(
                    "student_dashboard"
                )
            )

        error = (
            "Invalid USN or password."
        )

    return render_template(
        "student_login.html",
        error=error
    )


# =========================================================
# STUDENT REGISTRATION
# =========================================================

@app.route(
    "/student/register",
    methods=["GET", "POST"]
)
def student_register():

    if student_logged_in():
        return redirect(url_for("student_dashboard"))

    message = None
    message_type = "success"

    if request.method == "POST":
        usn = request.form.get("usn", "").strip().upper()
        name = request.form.get("name", "").strip()
        parent_name = request.form.get("parent_name", "").strip()
        dob = request.form.get("dob", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        course = request.form.get("course", "").strip()
        branch = request.form.get("branch", "").strip()
        year = request.form.get("year", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        required_fields = [
            usn, name, parent_name, dob, email,
            phone, course, branch, year, password
        ]

        db = get_db()

        if not all(required_fields):
            message = "Please complete every registration field."
            message_type = "error"
        elif password != confirm_password:
            message = "Passwords do not match."
            message_type = "error"
        elif len(password) < 6:
            message = "Password must contain at least 6 characters."
            message_type = "error"
        elif db.execute(
            "SELECT 1 FROM students WHERE usn = ?",
            (usn,)
        ).fetchone():
            message = f"USN {usn} is already registered or awaiting approval."
            message_type = "error"
        else:
            db.execute(
                """
                INSERT INTO students
                    (
                        usn, name, parent_name, dob, email, phone,
                        course, branch, year, password_hash, status
                    )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')
                """,
                (
                    usn, name, parent_name, dob, email, phone,
                    course, branch, year, generate_password_hash(password)
                )
            )
            db.commit()
            message = (
                "Registration sent successfully. "
                "Please wait for admin approval before signing in."
            )

        db.close()

    return render_template(
        "student_register.html",
        message=message,
        message_type=message_type
    )


# =========================================================
# STUDENT LOGOUT
# =========================================================

@app.route("/student/logout")
def student_logout():

    # Only remove the student session.
    session.pop(
        "student_id",
        None
    )

    return redirect(
        url_for("index")
    )


# =========================================================
# STUDENT DASHBOARD
# =========================================================

@app.route("/student/dashboard")
def student_dashboard():

    if not student_logged_in():

        return redirect(
            url_for("student_login")
        )

    db = get_db()

    student = db.execute(
        """
        SELECT *
        FROM students
        WHERE id = ?
        """,
        (session["student_id"],)
    ).fetchone()

    if not student:

        db.close()

        session.pop(
            "student_id",
            None
        )

        return redirect(
            url_for("student_login")
        )

    scholarship = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'SCHOLARSHIP'
        ORDER BY id DESC
        LIMIT 1
        """,
        (student["id"],)
    ).fetchone()

    admission = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'HIGHER_SEMESTER_ADMISSION'
        ORDER BY id DESC
        LIMIT 1
        """,
        (student["id"],)
    ).fetchone()

    db.close()

    verification_id = generate_verification_id(
        student["usn"],
        student["dob"]
    )

    return render_template(
        "student_dashboard.html",
        student=student,
        scholarship=scholarship,
        admission=admission,
        verification_id=verification_id
    )


# =========================================================
# NORMAL STATUS API
# =========================================================

@app.route("/student/status")
def student_status():

    if not student_logged_in():

        response = jsonify({
            "success": False,
            "message": "Login required."
        })

        response.status_code = 401

        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )

        return response

    db = get_db()

    scholarship = db.execute(
        """
        SELECT
            id,
            verification_id,
            purpose,
            status,
            admin_message,
            submitted_at,
            reviewed_at,
            updated_at
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'SCHOLARSHIP'
        ORDER BY id DESC
        LIMIT 1
        """,
        (session["student_id"],)
    ).fetchone()

    admission = db.execute(
        """
        SELECT
            id,
            verification_id,
            purpose,
            status,
            admin_message,
            submitted_at,
            reviewed_at,
            updated_at
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'HIGHER_SEMESTER_ADMISSION'
        ORDER BY id DESC
        LIMIT 1
        """,
        (session["student_id"],)
    ).fetchone()

    db.close()

    response = jsonify({
        "success": True,

        "scholarship":
            row_to_status(scholarship),

        "admission":
            row_to_status(admission)
    })

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, max-age=0"
    )

    response.headers["Pragma"] = "no-cache"

    response.headers["Expires"] = "0"

    return response


def row_to_status(row):

    if not row:

        return {
            "id": None,
            "verification_id": "",
            "purpose": "",
            "status": "NOT_SUBMITTED",
            "admin_message": "",
            "submitted_at": "",
            "reviewed_at": "",
            "updated_at": ""
        }

    return {
        "id":
            row["id"],

        "verification_id":
            row["verification_id"],

        "purpose":
            row["purpose"],

        "status":
            row["status"],

        "admin_message":
            row["admin_message"]
            or "",

        "submitted_at":
            row["submitted_at"]
            or "",

        "reviewed_at":
            row["reviewed_at"]
            or "",

        "updated_at":
            row["updated_at"]
            or ""
    }


# =========================================================
# LIVE STATUS STREAM
#
# This replaces the old repeated browser polling.
#
# Browser opens one persistent connection.
# When updated_at/status/message changes, Flask immediately
# sends the new application status to that browser.
# =========================================================

@app.route(
    "/student/status/stream/<int:verification_id>"
)
def student_status_stream(
    verification_id
):

    if not student_logged_in():

        return (
            "Unauthorized",
            401
        )

    db = get_db()

    verification = db.execute(
        """
        SELECT
            v.*,
            s.name AS student_name
        FROM verifications v
        JOIN students s
            ON s.id = v.student_id
        WHERE v.id = ?
          AND v.student_id = ?
        """,
        (
            verification_id,
            session["student_id"]
        )
    ).fetchone()

    db.close()

    if not verification:

        return (
            "Application not found.",
            404
        )


    @stream_with_context
    def generate():

        last_state = None

        last_heartbeat = time.time()

        while True:

            try:

                db = get_db()

                row = db.execute(
                    """
                    SELECT
                        id,
                        verification_id,
                        purpose,
                        status,
                        admin_message,
                        submitted_at,
                        reviewed_at,
                        updated_at
                    FROM verifications
                    WHERE id = ?
                      AND student_id = ?
                    """,
                    (
                        verification_id,
                        session["student_id"]
                    )
                ).fetchone()

                db.close()


                if not row:
                    break


                payload = row_to_status(
                    row
                )


                state = json.dumps(
                    payload,
                    sort_keys=True
                )


                # Send only when something actually changed.
                if state != last_state:

                    yield (
                        "event: status_update\n"
                        "data: "
                        + state
                        + "\n\n"
                    )

                    last_state = state


                # Keep browser/proxy connection alive.
                if (
                    time.time()
                    - last_heartbeat
                    >= 10
                ):

                    yield ": heartbeat\n\n"

                    last_heartbeat = (
                        time.time()
                    )


                time.sleep(0.20)


            except GeneratorExit:

                break

            except Exception as error:

                print(
                    "Status stream error:",
                    error
                )

                break


    response = Response(
        generate(),
        mimetype="text/event-stream"
    )

    response.headers["Cache-Control"] = (
        "no-cache, no-store, must-revalidate"
    )

    response.headers["X-Accel-Buffering"] = "no"

    response.headers["Connection"] = "keep-alive"

    return response


# =========================================================
# PARTICULAR APPLICATION STATUS
# =========================================================

@app.route(
    "/student/check-status"
)
def student_check_status():

    if not student_logged_in():

        return redirect(
            url_for("student_login")
        )

    db = get_db()

    scholarship = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'SCHOLARSHIP'
        ORDER BY id DESC
        LIMIT 1
        """,
        (session["student_id"],)
    ).fetchone()

    admission = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE student_id = ?
          AND purpose = 'HIGHER_SEMESTER_ADMISSION'
        ORDER BY id DESC
        LIMIT 1
        """,
        (session["student_id"],)
    ).fetchone()

    db.close()

    return render_template(
        "student_status.html",
        scholarship=scholarship,
        admission=admission
    )


# =========================================================
# INDIVIDUAL APPLICATION STATUS
# =========================================================

@app.route(
    "/student/check-status/<int:verification_id>"
)
def student_application_status(
    verification_id
):

    if not student_logged_in():

        return redirect(
            url_for("student_login")
        )

    db = get_db()

    verification = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE id = ?
          AND student_id = ?
        """,
        (
            verification_id,
            session["student_id"]
        )
    ).fetchone()

    if not verification:

        db.close()

        return (
            "Application not found.",
            404
        )

    if (
        verification["purpose"]
        ==
        "SCHOLARSHIP"
    ):

        submitted = db.execute(
            """
            SELECT *
            FROM scholarship_details
            WHERE verification_id = ?
            """,
            (verification_id,)
        ).fetchone()

    else:

        submitted = db.execute(
            """
            SELECT *
            FROM admission_details
            WHERE verification_id = ?
            """,
            (verification_id,)
        ).fetchone()

    documents = db.execute(
        """
        SELECT *
        FROM documents
        WHERE verification_id = ?
        ORDER BY id ASC
        """,
        (verification_id,)
    ).fetchall()

    db.close()

    return render_template(
        "student_application_status.html",
        verification=verification,
        submitted=submitted,
        documents=documents
    )


# =========================================================
# STUDENT VERIFICATION
# =========================================================

@app.route(
    "/student/verification",
    methods=["GET", "POST"]
)
def student_verification():

    if not student_logged_in():

        return redirect(
            url_for("student_login")
        )

    db = get_db()

    student = db.execute(
        """
        SELECT *
        FROM students
        WHERE id = ?
        """,
        (session["student_id"],)
    ).fetchone()

    if not student:

        db.close()

        session.pop(
            "student_id",
            None
        )

        return redirect(
            url_for("student_login")
        )

    verification_id = generate_verification_id(
        student["usn"],
        student["dob"]
    )


    # =====================================================
    # GET
    # =====================================================

    if request.method == "GET":

        selected_purpose = (
            request.args
            .get(
                "purpose",
                ""
            )
            .strip()
            .upper()
        )

        if selected_purpose not in [
            "SCHOLARSHIP",
            "HIGHER_SEMESTER_ADMISSION"
        ]:

            selected_purpose = ""

        resubmission_required = False
        if selected_purpose:
            latest_request = db.execute(
                """
                SELECT status
                FROM verifications
                WHERE student_id = ?
                  AND purpose = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (
                    student["id"],
                    selected_purpose
                )
            ).fetchone()
            resubmission_required = (
                latest_request is not None
                and latest_request["status"] == "CORRECTION_REQUIRED"
            )

        db.close()

        return render_template(
            "student_verification.html",
            student=student,
            verification_id=verification_id,
            selected_purpose=selected_purpose,
            resubmission_required=resubmission_required
        )


    # =====================================================
    # POST
    # =====================================================

    if (
        request.content_length
        and request.content_length > MAX_UPLOAD_REQUEST_SIZE
    ):
        db.close()
        return (
            "The upload is too large. Keep the complete request below 2 MB "
            "and upload fewer/smaller files.",
            413
        )

    purpose = (
        request.form
        .get(
            "purpose",
            ""
        )
        .strip()
        .upper()
    )

    if purpose not in [
        "SCHOLARSHIP",
        "HIGHER_SEMESTER_ADMISSION"
    ]:

        db.close()

        return (
            "Please select a valid verification service.",
            400
        )

    def render_admission_upload_error(message, status=400):
        latest_request = db.execute(
            """
            SELECT status
            FROM verifications
            WHERE student_id = ?
              AND purpose = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (
                student["id"],
                purpose
            )
        ).fetchone()
        resubmission_required = (
            latest_request is not None
            and latest_request["status"] == "CORRECTION_REQUIRED"
        )
        db.close()
        return (
            render_template(
                "student_verification.html",
                student=student,
                verification_id=verification_id,
                selected_purpose="HIGHER_SEMESTER_ADMISSION",
                resubmission_required=resubmission_required,
                form_error=message,
            ),
            status,
        )


    # =====================================================
    # ACTIVE REQUEST CHECK
    # =====================================================

    active_request = db.execute(
        """
        SELECT id
        FROM verifications
        WHERE student_id = ?
          AND purpose = ?
          AND status = 'UNDER_REVIEW'
        LIMIT 1
        """,
        (
            student["id"],
            purpose
        )
    ).fetchone()

    if active_request:

        db.close()

        return (
            "You already have an active request under review for this service.",
            400
        )


    # =====================================================
    # COMMON
    # =====================================================

    submitted_name = (
        request.form
        .get(
            "name",
            ""
        )
        .strip()
    )

    submitted_usn = (
        request.form
        .get(
            "usn",
            ""
        )
        .strip()
        .upper()
    )


    if not submitted_name:

        db.close()

        return (
            "Name is required.",
            400
        )


    if not submitted_usn:

        db.close()

        return (
            "USN is required.",
            400
        )


    # =====================================================
    # SCHOLARSHIP
    # =====================================================

    if purpose == "SCHOLARSHIP":

        ssp_id = (
            request.form
            .get(
                "ssp_id",
                ""
            )
            .strip()
        )

        mobile = (
            request.form
            .get(
                "mobile",
                ""
            )
            .strip()
        )

        nsp_otr = (
            request.form
            .get(
                "nsp_otr",
                ""
            )
            .strip()
        )

        acknowledgement = request.files.get(
            "acknowledgement"
        )


        if not ssp_id:

            db.close()

            return (
                "SSP ID is required.",
                400
            )


        if (
            not mobile.isdigit()
            or len(mobile) != 10
        ):

            db.close()

            return (
                "Please enter a valid 10-digit mobile number.",
                400
            )


        if not nsp_otr:

            db.close()

            return (
                "NSP OTR number is required.",
                400
            )


        if (
            not acknowledgement
            or not acknowledgement.filename
        ):

            db.close()

            return (
                "Scholarship acknowledgement is required.",
                400
            )


        if not allowed_file(
            acknowledgement.filename
        ):

            db.close()

            return (
                "Acknowledgement must be a PDF.",
                400
            )

        if acknowledgement.filename.rsplit(".", 1)[-1].lower() != "pdf":
            db.close()
            return (
                "Acknowledgement must be a PDF.",
                400
            )

        scholarship_pdf_result = validate_scholarship_acknowledgement(
            acknowledgement,
            ssp_id,
        )
        if not scholarship_pdf_result["valid"]:
            db.close()
            return (
                scholarship_pdf_result["error"],
                400,
            )


        name_match = (
            submitted_name
            .strip()
            .lower()
            ==
            student["name"]
            .strip()
            .lower()
        )


        usn_match = (
            submitted_usn
            ==
            student["usn"]
            .strip()
            .upper()
        )


        match_status = (
            "MATCH"
            if name_match and usn_match
            else "MISMATCH"
        )


        now = current_time()


        cursor = db.execute(
            """
            INSERT INTO verifications (
                student_id,
                verification_id,
                purpose,
                status,
                admin_message,
                ocr_name,
                ocr_usn,
                match_status,
                submitted_at,
                reviewed_at,
                reviewed_by,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            RETURNING id
            """,
            (
                student["id"],
                verification_id,
                purpose,
                "UNDER_REVIEW",
                None,
                None,
                None,
                match_status,
                now,
                None,
                None,
                now
            )
        )


        verification_db_id = cursor.fetchone()["id"]


        # Scholarship details
        db.execute(
            """
            INSERT INTO scholarship_details (
                verification_id,
                name,
                usn,
                ssp_id,
                mobile,
                nsp_otr
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                verification_db_id,
                submitted_name,
                submitted_usn,
                ssp_id,
                mobile,
                nsp_otr
            )
        )


        # Scholarship acknowledgement
        original_name = secure_filename(
            acknowledgement.filename
        )

        stored_name = (
            uuid.uuid4().hex
            + "_"
            + original_name
        )

        acknowledgement.stream.seek(0)
        acknowledgement_data = acknowledgement.stream.read()
        acknowledgement.save(
            os.path.join(
                UPLOAD_FOLDER,
                stored_name
            )
        )


        db.execute(
            """
            INSERT INTO documents (
                verification_id,
                doc_type,
                filename,
                original_name,
                ocr_result,
                file_data
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                verification_db_id,
                "SCHOLARSHIP_ACKNOWLEDGEMENT",
                stored_name,
                acknowledgement.filename,
                json.dumps({
                    "ssp_id": scholarship_pdf_result["student_id"],
                    "ocr_status": "READ",
                    "valid_ssp_acknowledgement": True,
                }),
                acknowledgement_data,
            )
        )


        # Audit
        db.execute(
            """
            INSERT INTO audit_logs (
                verification_id,
                action,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                verification_db_id,
                "SUBMITTED",
                "Scholarship verification with acknowledgement submitted.",
                now
            )
        )


        db.commit()

        db.close()


        return redirect(
            url_for(
                "student_application_status",
                verification_id=verification_db_id
            )
        )


    # =====================================================
    # HIGHER SEMESTER ADMISSION
    # =====================================================

    parent_name = (
        request.form
        .get(
            "parent_name",
            ""
        )
        .strip()
    )

    course = (
        request.form
        .get(
            "course",
            ""
        )
        .strip()
    )

    branch = (
        request.form
        .get(
            "branch",
            ""
        )
        .strip()
    )

    semester = (
        request.form
        .get(
            "semester",
            ""
        )
        .strip()
    )

    seat_category = (
        request.form
        .get(
            "seat_category",
            ""
        )
        .strip()
    )

    address = (
        request.form
        .get(
            "address",
            ""
        )
        .strip()
    )

    mobile = (
        request.form
        .get(
            "mobile",
            ""
        )
        .strip()
    )

    marks_cards = [
        file
        for file in request.files.getlist(
            "marks_cards"
        )
        if file
        and file.filename
    ]

    id_card = request.files.get(
        "id_card"
    )


    validations = [
        (
            parent_name,
            "Father/Mother name is required."
        ),
        (
            course,
            "Course is required."
        ),
        (
            branch,
            "Branch is required."
        ),
        (
            semester,
            "Semester is required."
        ),
        (
            seat_category,
            "Seat allotment category is required."
        ),
        (
            address,
            "Address is required."
        )
    ]


    for value, message in validations:

        if not value:

            db.close()

            return (
                message,
                400
            )


    if (
        not mobile.isdigit()
        or len(mobile) != 10
    ):

        db.close()

        return (
            "Please enter a valid 10-digit mobile number.",
            400
        )


    if not marks_cards:
        return render_admission_upload_error(
            "MARKS CARD ERROR: Please upload at least one marks card."
        )


    if (
        not id_card
        or not id_card.filename
    ):
        return render_admission_upload_error(
            "ID CARD ERROR: Please upload the student ID card."
        )


    for file in marks_cards:

        if not allowed_file(
            file.filename
        ):
            return render_admission_upload_error(
                "MARKS CARD ERROR: Upload a PDF, JPG, JPEG or PNG file."
            )


    if not allowed_file(
        id_card.filename
    ):
        return render_admission_upload_error(
            "ID CARD ERROR: Upload a PDF, JPG, JPEG or PNG file."
        )

    markcard_ocr_results = []
    for file in marks_cards:
        ocr_result = read_markcard(file)
        error_type = ocr_result.pop("error_type", None)
        if error_type:
            app.logger.warning(
                "Marks-card OCR failed (%s).",
                error_type,
            )

            if ocr_result.get("ocr_status") == "UNAVAILABLE":
                return render_admission_upload_error(
                    "MARKS CARD OCR ERROR: Verification is unavailable because PDF/OCR dependencies are missing. Install the project requirements and restart the app.",
                    503
                )

            if error_type == "TesseractNotFoundError":
                return render_admission_upload_error(
                    "MARKS CARD OCR ERROR: The image OCR engine could not read this marks card. Upload a clearer image or searchable PDF.",
                    503
                )

        if not is_valid_markcard(ocr_result):
            return render_admission_upload_error(
                "MARKS CARD ERROR: This file is not a readable valid grade card. Upload a marks card showing the student's name, USN, CGPA, SGPA, and subjects.",
            )

        comparisons = _markcard_comparisons(
            ocr_result,
            student,
            {
                "name": submitted_name,
                "usn": submitted_usn,
                "parent_name": parent_name,
            },
        )
        if not _markcard_identity_matches(comparisons):
            return render_admission_upload_error(
                "MARKS CARD MISMATCH: The name, USN, or parent name does not match the student record and application. Upload the correct student's marks card.",
            )

        ocr_result["comparisons"] = comparisons
        file.stream.seek(0)
        markcard_ocr_results.append(ocr_result)


    browser_ocr_name = request.form.get("id_card_ocr_name", "").strip()
    browser_ocr_usn = request.form.get("id_card_ocr_usn", "").strip().upper()
    browser_ocr_text = request.form.get("id_card_ocr_text", "").strip()

    if not browser_ocr_usn and browser_ocr_text:
        from markcard_ocr import parse_student_id_text
        browser_result = parse_student_id_text(browser_ocr_text)
        browser_ocr_name = browser_result["name"] or browser_ocr_name
        browser_ocr_usn = (browser_result["usn"] or "").upper()

    if browser_ocr_name and browser_ocr_usn:
        id_card_ocr_result = {
            "name": browser_ocr_name,
            "usn": browser_ocr_usn,
            "ocr_status": "READ",
            "error": None,
            "ocr_text": browser_ocr_text,
        }
        error_type = None
    else:
        id_card_ocr_result = read_student_id(id_card)
        error_type = id_card_ocr_result.pop("error_type", None)

    if error_type:
        app.logger.warning("Student ID OCR failed (%s).", error_type)

        if id_card_ocr_result.get("ocr_status") == "UNAVAILABLE":
            return render_admission_upload_error(
                "ID CARD OCR ERROR: Verification is unavailable because PDF/OCR dependencies are missing. Install the project requirements and restart the app.",
                503
            )

        if error_type == "TesseractNotFoundError":
            return render_admission_upload_error(
                "ID CARD OCR ERROR: The image OCR engine could not read this ID card. Upload a clearer photo or searchable PDF.",
                503
            )

    if not id_card_ocr_result.get("name") or not id_card_ocr_result.get("usn"):
        app.logger.warning(
            "Student ID OCR could not detect name and USN; sending request for manual admin review."
        )
        id_card_ocr_result["ocr_text"] = browser_ocr_text or id_card_ocr_result.get("ocr_text", "")
        id_card_ocr_result["error"] = (
            "OCR could not detect both name and USN. "
            "Please verify the uploaded ID card manually."
        )
        ocr_name = None
        ocr_usn = None
        match_status = "NOT_DETECTED"
    else:
        id_card_ocr_result["comparisons"] = _identity_comparisons(
            id_card_ocr_result,
            student,
            {
                "name": submitted_name,
                "usn": submitted_usn,
            },
        )
        if not _identity_matches(id_card_ocr_result["comparisons"]):
            return render_admission_upload_error(
                "ID CARD MISMATCH: The name or USN does not match the student record and application. Upload the correct student's ID card.",
            )

        ocr_name = id_card_ocr_result["name"]
        ocr_usn = id_card_ocr_result["usn"]
        match_status = "MATCH"


    # =====================================================
    # SAVE ADMISSION
    # =====================================================

    now = current_time()


    cursor = db.execute(
        """
        INSERT INTO verifications (
            student_id,
            verification_id,
            purpose,
            status,
            admin_message,
            ocr_name,
            ocr_usn,
            match_status,
            submitted_at,
            reviewed_at,
            reviewed_by,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        RETURNING id
        """,
        (
            student["id"],
            verification_id,
            purpose,
            "UNDER_REVIEW",
            None,
            ocr_name or None,
            ocr_usn or None,
            match_status,
            now,
            None,
            None,
            now
        )
    )


    verification_db_id = cursor.fetchone()["id"]


    db.execute(
        """
        INSERT INTO admission_details (
            verification_id,
            name,
            usn,
            parent_name,
            course,
            branch,
            semester,
            seat_category,
            address,
            mobile
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            verification_db_id,
            submitted_name,
            submitted_usn,
            parent_name,
            course,
            branch,
            semester,
            seat_category,
            address,
            mobile
        )
    )


    # =====================================================
    # MARKS CARDS
    # =====================================================

    for file, ocr_result in zip(marks_cards, markcard_ocr_results):

        file.stream.seek(0)
        file_data = file.stream.read()
        file.stream.seek(0)

        original_name = secure_filename(
            file.filename
        )

        stored_name = (
            uuid.uuid4().hex
            + "_"
            + original_name
        )

        file.save(
            os.path.join(
                UPLOAD_FOLDER,
                stored_name
            )
        )


        db.execute(
            """
            INSERT INTO documents (
                verification_id,
                doc_type,
                filename,
                original_name,
                ocr_result,
                file_data
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                verification_db_id,
                "MARKS_CARD",
                stored_name,
                file.filename,
                json.dumps(ocr_result),
                file_data,
            )
        )


    # =====================================================
    # ID CARD
    # =====================================================

    id_card.stream.seek(0)

    original_name = secure_filename(
        id_card.filename
    )

    stored_name = (
        uuid.uuid4().hex
        + "_"
        + original_name
    )

    id_card.stream.seek(0)
    id_card_data = id_card.stream.read()
    id_card.stream.seek(0)

    id_card.save(
        os.path.join(
            UPLOAD_FOLDER,
            stored_name
        )
    )


    db.execute(
        """
        INSERT INTO documents (
            verification_id,
            doc_type,
            filename,
            original_name,
            ocr_result,
            file_data
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            verification_db_id,
            "ID_CARD",
            stored_name,
            id_card.filename,
            json.dumps(id_card_ocr_result),
        id_card_data,
        )
    )


    # =====================================================
    # AUDIT
    # =====================================================

    db.execute(
        """
        INSERT INTO audit_logs (
            verification_id,
            action,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            verification_db_id,
            "SUBMITTED",
            "Higher semester admission submitted.",
            now
        )
    )


    db.commit()

    db.close()


    return redirect(
        url_for(
            "student_application_status",
            verification_id=verification_db_id
        )
    )


# =========================================================
# ADMIN LOGIN
# =========================================================

@app.route(
    "/admin/login",
    methods=["GET", "POST"]
)
def admin_login():

    if admin_logged_in():

        return redirect(
            url_for("admin_dashboard")
        )


    error = None


    if request.method == "POST":

        admin_id = (
            request.form
            .get(
                "admin_id",
                ""
            )
            .strip()
            .upper()
        )

        password = request.form.get(
            "password",
            ""
        )


        db = get_db()


        admin = db.execute(
            """
            SELECT *
            FROM admins
            WHERE admin_id = ?
            """,
            (admin_id,)
        ).fetchone()


        db.close()


        if (
            admin
            and check_password_hash(
                admin["password_hash"],
                password
            )
        ):

            # Do NOT clear student session.
            session.permanent = True

            session["admin_id"] = (
                admin["id"]
            )

            return redirect(
                url_for("admin_dashboard")
            )


        error = (
            "Invalid administrator credentials."
        )


    return render_template(
        "admin_login.html",
        error=error
    )


# =========================================================
# ADMIN LOGOUT
# =========================================================

@app.route("/admin/logout")
def admin_logout():

    # Only remove admin session.
    session.pop(
        "admin_id",
        None
    )

    return redirect(
        url_for("index")
    )


# =========================================================
# ADMIN DASHBOARD
# =========================================================

@app.route("/admin/dashboard")
def admin_dashboard():

    if not admin_logged_in():

        return redirect(
            url_for("admin_login")
        )


    db = get_db()


    stats = {}


    stats["total"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        """
    ).fetchone()[0]


    stats["under_review"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE status = 'UNDER_REVIEW'
        """
    ).fetchone()[0]


    stats["correction_required"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE status = 'CORRECTION_REQUIRED'
        """
    ).fetchone()[0]


    stats["verified"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE status = 'VERIFIED'
        """
    ).fetchone()[0]


    stats["rejected"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE status = 'REJECTED'
        """
    ).fetchone()[0]


    stats["scholarship_pending"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE purpose = 'SCHOLARSHIP'
          AND status = 'UNDER_REVIEW'
        """
    ).fetchone()[0]


    stats["admission_pending"] = db.execute(
        """
        SELECT COUNT(*)
        FROM verifications
        WHERE purpose = 'HIGHER_SEMESTER_ADMISSION'
          AND status = 'UNDER_REVIEW'
        """
    ).fetchone()[0]

    stats["student_pending"] = db.execute(
        """
        SELECT COUNT(*)
        FROM students
        WHERE status = 'PENDING'
        """
    ).fetchone()[0]


    db.close()


    return render_template(
        "admin_dashboard.html",
        stats=stats
    )


# =========================================================
# ADMIN SCHOLARSHIP QUEUE
# =========================================================

@app.route("/admin/scholarships")
def admin_scholarships():

    return admin_queue(
        "SCHOLARSHIP"
    )


# =========================================================
# ADMIN ADMISSION QUEUE
# =========================================================

@app.route("/admin/admissions")
def admin_admissions():

    return admin_queue(
        "HIGHER_SEMESTER_ADMISSION"
    )


# =========================================================
# ADMIN STUDENT REGISTRATION
# =========================================================

@app.route(
    "/admin/students",
    methods=["GET", "POST"]
)
def admin_students():

    if not admin_logged_in():

        return redirect(
            url_for("admin_login")
        )


    message = None
    message_type = "success"


    if request.method == "POST":

        action = request.form.get(
            "action",
            ""
        )

        db = get_db()


        if action == "add":

            usn = request.form.get(
                "usn",
                ""
            ).strip().upper()

            name = request.form.get(
                "name",
                ""
            ).strip()

            parent_name = request.form.get(
                "parent_name",
                ""
            ).strip()

            dob = request.form.get(
                "dob",
                ""
            ).strip()

            email = request.form.get(
                "email",
                ""
            ).strip()

            phone = request.form.get(
                "phone",
                ""
            ).strip()

            course = request.form.get(
                "course",
                ""
            ).strip()

            branch = request.form.get(
                "branch",
                ""
            ).strip()

            year = request.form.get(
                "year",
                ""
            ).strip()

            password = request.form.get(
                "password",
                ""
            )

            confirm_password = request.form.get(
                "confirm_password",
                ""
            )


            required_fields = [
                usn,
                name,
                parent_name,
                dob,
                email,
                phone,
                course,
                branch,
                year,
                password
            ]


            if not all(required_fields):

                message = (
                    "Please complete every student registration field."
                )

                message_type = "error"

            elif password != confirm_password:

                message = (
                    "Passwords do not match."
                )

                message_type = "error"

            elif len(password) < 6:

                message = (
                    "Password must contain at least 6 characters."
                )

                message_type = "error"

            elif db.execute(
                "SELECT 1 FROM students WHERE usn = ?",
                (usn,)
            ).fetchone():

                message = (
                    f"USN {usn} is already registered."
                )

                message_type = "error"

            else:

                db.execute(
                    """
                    INSERT INTO students
                        (
                            usn,
                            name,
                            parent_name,
                            dob,
                            email,
                            phone,
                            course,
                            branch,
                            year,
                            password_hash,
                            status
                        )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
                    """,
                    (
                        usn,
                        name,
                        parent_name,
                        dob,
                        email,
                        phone,
                        course,
                        branch,
                        year,
                        generate_password_hash(password)
                    )
                )

                db.commit()

                message = (
                    f"Student {name} ({usn}) added successfully."
                )


        elif action in ("approve", "reject"):

            usn = request.form.get(
                "student_usn",
                ""
            ).strip().upper()

            student = db.execute(
                """
                SELECT id, name, status
                FROM students
                WHERE usn = ?
                """,
                (usn,)
            ).fetchone()

            if student is None:
                message = f"No student found with USN {usn}."
                message_type = "error"
            elif student["status"] != "PENDING":
                message = f"{usn} is not awaiting approval."
                message_type = "error"
            else:
                new_status = (
                    "ACTIVE" if action == "approve" else "REJECTED"
                )
                db.execute(
                    "UPDATE students SET status = ? WHERE id = ?",
                    (new_status, student["id"])
                )
                db.commit()

                if action == "approve":
                    message = (
                        f"Student {student['name']} ({usn}) approved "
                        "and can now sign in."
                    )
                else:
                    message = (
                        f"Student {student['name']} ({usn}) registration rejected."
                    )


        elif action == "delete":

            usn = request.form.get(
                "delete_usn",
                ""
            ).strip().upper()

            confirmation = request.form.get(
                "confirm_usn",
                ""
            ).strip().upper()

            student = db.execute(
                """
                SELECT id, name
                FROM students
                WHERE usn = ?
                """,
                (usn,)
            ).fetchone()


            if student is None:

                message = (
                    f"No student found with USN {usn}."
                )

                message_type = "error"

            elif confirmation != usn:

                message = (
                    "Deletion cancelled. USN confirmation did not match."
                )

                message_type = "error"

            else:

                db.execute(
                    "DELETE FROM students WHERE id = ?",
                    (student["id"],)
                )

                db.commit()

                message = (
                    f"Student {student['name']} ({usn}) deleted."
                )

        else:

            message = "Unknown student action."

            message_type = "error"


        db.close()


    db = get_db()

    students = db.execute(
        """
        SELECT
            id,
            usn,
            name,
            parent_name,
            dob,
            email,
            phone,
            course,
            branch,
            year,
            status
        FROM students
        ORDER BY name ASC, usn ASC
        """
    ).fetchall()

    db.close()


    return render_template(
        "student_registration.html",
        students=students,
        message=message,
        message_type=message_type
    )


# =========================================================
# ADMIN QUEUE
# =========================================================

def admin_queue(purpose):

    if not admin_logged_in():

        return redirect(
            url_for("admin_login")
        )


    db = get_db()


    verifications = db.execute(
        """
        SELECT
            v.id,
            v.verification_id,
            v.purpose,
            v.status,
            v.match_status,
            v.submitted_at,
            v.updated_at,
            s.name AS student_name,
            s.usn AS student_usn
        FROM verifications v
        JOIN students s
            ON s.id = v.student_id
        WHERE v.purpose = ?
        ORDER BY
            CASE
                WHEN v.status = 'UNDER_REVIEW'
                THEN 0
                ELSE 1
            END,
            v.id DESC
        """,
        (purpose,)
    ).fetchall()


    db.close()


    return render_template(
        "queue.html",
        purpose=purpose,
        verifications=verifications
    )


# =========================================================
# ADMIN REVIEW DETAIL
# =========================================================

@app.route(
    "/admin/verification/<int:verification_id>"
)
def admin_verification_detail(
    verification_id
):

    if not admin_logged_in():

        return redirect(
            url_for("admin_login")
        )


    db = get_db()


    verification = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE id = ?
        """,
        (verification_id,)
    ).fetchone()


    if not verification:

        db.close()

        return (
            "Verification request not found.",
            404
        )


    student = db.execute(
        """
        SELECT *
        FROM students
        WHERE id = ?
        """,
        (verification["student_id"],)
    ).fetchone()


    if (
        verification["purpose"]
        ==
        "SCHOLARSHIP"
    ):

        submitted = db.execute(
            """
            SELECT *
            FROM scholarship_details
            WHERE verification_id = ?
            """,
            (verification_id,)
        ).fetchone()

    else:

        submitted = db.execute(
            """
            SELECT *
            FROM admission_details
            WHERE verification_id = ?
            """,
            (verification_id,)
        ).fetchone()


    documents = db.execute(
        """
        SELECT *
        FROM documents
        WHERE verification_id = ?
        ORDER BY id ASC
        """,
        (verification_id,)
    ).fetchall()

    verification = dict(verification)
    reviewed_documents = []
    for row in documents:
        document = dict(row)
        raw_ocr_result = document.get("ocr_result")
        ocr_result = None
        should_read_legacy_id = (
            document["doc_type"] == "ID_CARD"
            and not raw_ocr_result
            and verification["purpose"] == "HIGHER_SEMESTER_ADMISSION"
        )

        if raw_ocr_result:
            try:
                decoded_result = json.loads(raw_ocr_result)
            except json.JSONDecodeError:
                app.logger.warning(
                    "Invalid stored OCR result for document %s.",
                    document["id"],
                )
                decoded_result = None

            if isinstance(decoded_result, dict):
                ocr_result = decoded_result
            else:
                ocr_result = {
                    "error": "Saved OCR results are unavailable.",
                    "ocr_status": "FAILED",
                }

        if should_read_legacy_id:
            id_card_path = os.path.join(
                UPLOAD_FOLDER,
                os.path.basename(document["filename"]),
            )
            if os.path.isfile(id_card_path):
                with open(id_card_path, "rb") as stream:
                    ocr_result = read_student_id(
                        FileStorage(
                            stream=stream,
                            filename=document["original_name"],
                        )
                    )
            else:
                ocr_result = {
                    "name": None,
                    "usn": None,
                    "error": "The saved ID-card file is not available for OCR.",
                    "ocr_status": "FAILED",
                }

            error_type = ocr_result.pop("error_type", None)
            if error_type:
                app.logger.warning(
                    "Legacy student ID OCR failed (%s).",
                    error_type,
                )

            db.execute(
                "UPDATE documents SET ocr_result = ? WHERE id = ?",
                (json.dumps(ocr_result), document["id"]),
            )

        if ocr_result is not None and submitted:
            if document["doc_type"] == "MARKS_CARD":
                ocr_result["comparisons"] = _markcard_comparisons(
                    ocr_result,
                    student,
                    submitted,
                )
            elif document["doc_type"] == "ID_CARD":
                ocr_result["comparisons"] = _identity_comparisons(
                    ocr_result,
                    student,
                    submitted,
                )

        if (
            document["doc_type"] == "ID_CARD"
            and verification["purpose"] == "HIGHER_SEMESTER_ADMISSION"
            and ocr_result is not None
        ):
            verification["ocr_name"] = ocr_result.get("name")
            verification["ocr_usn"] = ocr_result.get("usn")
            if (
                ocr_result.get("name")
                and ocr_result.get("usn")
                and ocr_result.get("comparisons")
            ):
                verification["match_status"] = (
                    "MATCH"
                    if _identity_matches(ocr_result["comparisons"])
                    else "MISMATCH"
                )
            else:
                verification["match_status"] = "NOT_DETECTED"

            db.execute(
                """
                UPDATE verifications
                SET ocr_name = ?, ocr_usn = ?, match_status = ?
                WHERE id = ?
                """,
                (
                    verification["ocr_name"],
                    verification["ocr_usn"],
                    verification["match_status"],
                    verification_id,
                ),
            )

        document["ocr_result"] = ocr_result
        reviewed_documents.append(document)

    documents = reviewed_documents
    db.commit()


    audit_logs = db.execute(
        """
        SELECT *
        FROM audit_logs
        WHERE verification_id = ?
        ORDER BY id DESC
        """,
        (verification_id,)
    ).fetchall()


    db.close()


    return render_template(
        "admin_verification_detail.html",
        verification=verification,
        student=student,
        submitted=submitted,
        documents=documents,
        audit_logs=audit_logs
    )


# =========================================================
# ADMIN DECISION
# =========================================================

@app.route(
    "/admin/verification/<int:verification_id>/decision",
    methods=["POST"]
)
def admin_decision(
    verification_id
):

    if not admin_logged_in():

        if request.is_json:

            return jsonify({
                "success": False,
                "message":
                    "Admin login required."
            }), 401

        return redirect(
            url_for("admin_login")
        )


    # =====================================================
    # JSON OR FORM
    # =====================================================

    if request.is_json:

        data = (
            request.get_json(
                silent=True
            )
            or {}
        )

    else:

        data = request.form.to_dict()


    decision = (
        data
        .get(
            "decision",
            ""
        )
        .strip()
        .upper()
    )


    admin_message = (
        data
        .get(
            "admin_message",
            ""
        )
        .strip()
    )

    manual_id_verified = (
        data
        .get(
            "manual_id_verified",
            ""
        )
        .strip()
        .lower()
        == "yes"
    )


    allowed_decisions = {
        "VERIFIED",
        "REJECTED",
        "CORRECTION_REQUIRED"
    }


    if decision not in allowed_decisions:

        if request.is_json:

            return jsonify({
                "success": False,
                "message":
                    "Please select a valid decision."
            }), 400

        return (
            "Please select a valid decision.",
            400
        )


    if (
        decision in {
            "REJECTED",
            "CORRECTION_REQUIRED"
        }
        and not admin_message
    ):

        if request.is_json:

            return jsonify({
                "success": False,
                "message":
                    "Please enter a message for the student."
            }), 400

        return (
            "Please enter a message for the student.",
            400
        )


    # =====================================================
    # GET APPLICATION
    # =====================================================

    db = get_db()


    verification = db.execute(
        """
        SELECT *
        FROM verifications
        WHERE id = ?
        """,
        (verification_id,)
    ).fetchone()


    if not verification:

        db.close()

        if request.is_json:

            return jsonify({
                "success": False,
                "message":
                    "Verification request not found."
            }), 404

        return (
            "Verification request not found.",
            404
        )

    if verification["status"] != "UNDER_REVIEW":
        db.close()
        message = (
            "A decision has already been recorded for this request. "
            "It cannot be changed."
        )
        if request.is_json:
            return jsonify({
                "success": False,
                "message": message,
            }), 409
        return message, 409


    # =====================================================
    # AUTO SUCCESS MESSAGE
    # =====================================================

    if decision == "VERIFIED":

        if (
            verification["purpose"]
            ==
            "SCHOLARSHIP"
        ):

            final_message = (
                "Scholarship verification successful."
            )

        else:

            final_message = (
                "Admission is successful."
            )

    else:

        final_message = admin_message


    now = current_time()
    final_ocr_name = verification["ocr_name"]
    final_ocr_usn = verification["ocr_usn"]
    final_match_status = verification["match_status"]

    if (
        decision == "VERIFIED"
        and verification["purpose"] == "HIGHER_SEMESTER_ADMISSION"
        and manual_id_verified
    ):
        submitted = db.execute(
            """
            SELECT name, usn
            FROM admission_details
            WHERE verification_id = ?
            """,
            (verification_id,),
        ).fetchone()
        if submitted:
            final_ocr_name = submitted["name"]
            final_ocr_usn = submitted["usn"]
        final_match_status = "MATCH"
        final_message = (
            "Admission is successful. "
            "The student ID card was verified manually by the administrator."
        )


    # =====================================================
    # UPDATE APPLICATION
    # =====================================================

    cursor = db.execute(
        """
        UPDATE verifications
        SET
            status = ?,
            admin_message = ?,
            ocr_name = ?,
            ocr_usn = ?,
            match_status = ?,
            reviewed_at = ?,
            reviewed_by = ?,
            updated_at = ?
        WHERE id = ?
          AND status = 'UNDER_REVIEW'
        """,
        (
            decision,
            final_message,
            final_ocr_name,
            final_ocr_usn,
            final_match_status,
            now,
            session["admin_id"],
            now,
            verification_id
        )
    )


    if cursor.rowcount != 1:

        db.rollback()

        db.close()

        message = (
            "A decision has already been recorded for this request. "
            "It cannot be changed."
        )
        if request.is_json:

            return jsonify({
                "success": False,
                "message": message,
            }), 409

        return (
            message,
            409
        )

    if (
        decision == "VERIFIED"
        and verification["purpose"] == "HIGHER_SEMESTER_ADMISSION"
        and verification["match_status"] == "NOT_DETECTED"
        and not manual_id_verified
    ):
        db.close()
        message = (
            "Open the uploaded ID card and confirm the manual name and USN "
            "verification before approving."
        )
        if request.is_json:
            return jsonify({
                "success": False,
                "message": message,
            }), 400
        return message, 400


    # =====================================================
    # AUDIT
    # =====================================================

    db.execute(
        """
        INSERT INTO audit_logs (
            verification_id,
            action,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            verification_id,
            decision,
            final_message,
            now
        )
    )


    # =====================================================
    # COMMIT FIRST
    #
    # The student live stream reads this committed value.
    # =====================================================

    db.commit()


    # =====================================================
    # VERIFY SAVED RECORD
    # =====================================================

    saved = db.execute(
        """
        SELECT
            id,
            verification_id,
            purpose,
            status,
            admin_message,
            submitted_at,
            reviewed_at,
            updated_at
        FROM verifications
        WHERE id = ?
        """,
        (verification_id,)
    ).fetchone()


    db.close()


    # =====================================================
    # CORRECT ADMIN QUEUE
    # =====================================================

    if (
        verification["purpose"]
        ==
        "SCHOLARSHIP"
    ):

        redirect_url = url_for(
            "admin_scholarships"
        )

    else:

        redirect_url = url_for(
            "admin_admissions"
        )


    # =====================================================
    # AJAX
    # =====================================================

    if request.is_json:

        response = jsonify({

            "success": True,

            "message":
                saved["admin_message"],

            "status":
                saved["status"],

            "verification_id":
                saved["verification_id"],

            "updated_at":
                saved["updated_at"],

            "redirect_url":
                redirect_url

        })

        response.headers["Cache-Control"] = (
            "no-store"
        )

        return response


    # =====================================================
    # NORMAL FORM
    # =====================================================

    return redirect(
        redirect_url
    )


# =========================================================
# ADMIN DOCUMENT
# =========================================================

@app.route(
    "/admin/document/<path:filename>"
)
def admin_document(filename):

    if not admin_logged_in():
        return (
            "Unauthorized.",
            401
        )

    db = get_db()
    document = db.execute(
        """
        SELECT filename, original_name, file_data
        FROM documents
        WHERE filename = ?
        """,
        (filename,),
    ).fetchone()
    db.close()

    if document:
        try:
            file_data = document["file_data"]
        except (KeyError, IndexError):
            file_data = None
    else:
        file_data = None

    if document and file_data:
        if hasattr(file_data, "tobytes"):
            file_data = file_data.tobytes()
        elif isinstance(file_data, memoryview):
            file_data = file_data.tobytes()

        extension = (
            document["original_name"]
            .rsplit(".", 1)[-1]
            .lower()
            if "." in document["original_name"]
            else ""
        )
        mime_types = {
            "pdf": "application/pdf",
            "jpg": "image/jpeg",
            "jpeg": "image/jpeg",
            "png": "image/png",
        }
        response = Response(
            file_data,
            mimetype=mime_types.get(extension, "application/octet-stream"),
        )
        response.headers["Content-Disposition"] = (
            "inline; filename="
            + document["original_name"].replace('"', "")
        )
        response.headers["Cache-Control"] = "private, no-store"
        return response

    disk_path = os.path.join(UPLOAD_FOLDER, filename)
    if os.path.isfile(disk_path):
        return send_from_directory(
            UPLOAD_FOLDER,
            filename
        )

    return (
        "The uploaded document is no longer available on this server.",
        404
    )



# =========================================================
# FILE SIZE ERROR
# =========================================================

@app.errorhandler(413)
def file_too_large(error):

    return (
        "Uploaded files cannot exceed 20 MB.",
        413
    )


# =========================================================
# RUN
# =========================================================

if __name__ == "__main__":

    print("=" * 60)
    print("SecureVerify")
    print("Ballari Institute of Technology and Management")
    print("http://127.0.0.1:5000")
    print("=" * 60)

    app.run(
        debug=True,
        threaded=True
    )