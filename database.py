import threading

from werkzeug.security import generate_password_hash


_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY = False


class DatabaseRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            if 0 <= key < len(self):
                return list(self.values())[key]
            raise IndexError(key)
        return super().__getitem__(key)


class PostgreSQLCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.lastrowid = None

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def execute(self, sql, params=None):
        sql = sql.replace("?", "%s")
        if params is None:
            self._cursor.execute(sql)
        else:
            self._cursor.execute(sql, params)
        return self

    def executemany(self, sql, params):
        sql = sql.replace("?", "%s")
        self._cursor.executemany(sql, params)
        return self

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            return None
        return DatabaseRow(row)

    def fetchall(self):
        return [
            DatabaseRow(row)
            for row in self._cursor.fetchall()
        ]


class PostgreSQLConnection:
    def __init__(self, connection):
        self._connection = connection
        self.row_factory = True

    def execute(self, sql, params=None):
        from psycopg.rows import dict_row

        cursor = self._connection.cursor(row_factory=dict_row)
        wrapped = PostgreSQLCursor(cursor)
        wrapped.execute(sql, params)
        return wrapped

    def executemany(self, sql, params):
        cursor = self._connection.cursor()
        wrapped = PostgreSQLCursor(cursor)
        wrapped.executemany(sql, params)
        return wrapped

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()


def connect_postgres(database_url):
    import psycopg
    from psycopg.rows import dict_row

    return PostgreSQLConnection(
        psycopg.connect(
            database_url,
            row_factory=dict_row,
            sslmode="require",
        )
    )


def ensure_postgres_schema(database_url):
    global _SCHEMA_READY

    if _SCHEMA_READY:
        return

    with _SCHEMA_LOCK:
        if _SCHEMA_READY:
            return

        db = connect_postgres(database_url)

        db.execute(
            """
            CREATE TABLE IF NOT EXISTS students (
                id BIGSERIAL PRIMARY KEY,
                usn TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                parent_name TEXT NOT NULL DEFAULT '',
                dob TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                course TEXT NOT NULL,
                branch TEXT NOT NULL,
                year TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE'
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id BIGSERIAL PRIMARY KEY,
                admin_id TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS verifications (
                id BIGSERIAL PRIMARY KEY,
                student_id BIGINT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
                verification_id TEXT NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'UNDER_REVIEW',
                admin_message TEXT,
                ocr_name TEXT,
                ocr_usn TEXT,
                match_status TEXT,
                submitted_at TEXT NOT NULL,
                reviewed_at TEXT,
                reviewed_by BIGINT REFERENCES admins(id) ON DELETE SET NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS scholarship_details (
                id BIGSERIAL PRIMARY KEY,
                verification_id BIGINT NOT NULL UNIQUE REFERENCES verifications(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                usn TEXT NOT NULL,
                ssp_id TEXT NOT NULL,
                mobile TEXT NOT NULL,
                nsp_otr TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS admission_details (
                id BIGSERIAL PRIMARY KEY,
                verification_id BIGINT NOT NULL UNIQUE REFERENCES verifications(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                usn TEXT NOT NULL,
                parent_name TEXT NOT NULL,
                course TEXT NOT NULL,
                branch TEXT NOT NULL,
                semester TEXT NOT NULL,
                seat_category TEXT NOT NULL,
                address TEXT NOT NULL,
                mobile TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id BIGSERIAL PRIMARY KEY,
                verification_id BIGINT NOT NULL REFERENCES verifications(id) ON DELETE CASCADE,
                doc_type TEXT NOT NULL,
                filename TEXT NOT NULL,
                original_name TEXT NOT NULL,
                ocr_result TEXT,
                file_data BYTEA
            )
            """
        )
        db.execute(
            "ALTER TABLE documents ADD COLUMN IF NOT EXISTS file_data BYTEA"
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id BIGSERIAL PRIMARY KEY,
                verification_id BIGINT NOT NULL REFERENCES verifications(id) ON DELETE CASCADE,
                action TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            )
            """
        )

        if db.execute(
            "SELECT 1 FROM admins WHERE admin_id = %s",
            ("ADMIN001",),
        ).fetchone() is None:
            db.execute(
                """
                INSERT INTO admins (admin_id, password_hash)
                VALUES (%s, %s)
                """,
                ("ADMIN001", generate_password_hash("admin123")),
            )

        demo_students = [
            ("3BR25CS411", "H Mallikarjuna", "H Ramappa", "2005-06-15",
             "mallikarjuna@example.com", "9886399439", "B.E.",
             "Computer Science and Engineering", "3rd Year", "malli123"),
            ("3BR25CS401", "Adil Basha", "Not provided", "2005-04-11",
             "adilbashably@gmail.com", "8746965346", "B.E.",
             "Computer Science and Engineering", "3rd Year", "student123"),
        ]

        for student in demo_students:
            if db.execute(
                "SELECT 1 FROM students WHERE usn = %s",
                (student[0],),
            ).fetchone() is None:
                db.execute(
                    """
                    INSERT INTO students (
                        usn, name, parent_name, dob, email, phone,
                        course, branch, year, password_hash
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        student[0], student[1], student[2], student[3],
                        student[4], student[5], student[6], student[7],
                        student[8], generate_password_hash(student[9]),
                    ),
                )

        db.commit()
        db.close()
        _SCHEMA_READY = True
