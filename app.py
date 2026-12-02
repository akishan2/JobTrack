
import os
import sqlite3
import uuid
from datetime import datetime, date
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_from_directory
)

from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


# ==================================================
# FLASK CONFIGURATION
# ==================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "change-this-secret-key-before-deployment"
)

app.config["UPLOAD_FOLDER"] = os.path.join(
    app.root_path, "uploads", "resumes"
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


# ==================================================
# DATABASE CONNECTION
# ==================================================

DATABASE = os.path.join(app.root_path, "jobtrack.db")


def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# ==================================================
# DATABASE INITIALIZATION
# ==================================================

def initialize_database():
    conn = get_db_connection()

    # Personal job tracker
    conn.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company TEXT NOT NULL,
            role TEXT NOT NULL,
            date TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    existing_columns = {
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(applications)"
        ).fetchall()
    }

    extra_columns = {
        "job_link": "TEXT",
        "salary": "TEXT",
        "location": "TEXT",
        "notes": "TEXT",
        "interview_date": "TEXT",
        "interview_time": "TEXT",
        "interview_round": "TEXT",
        "meeting_link": "TEXT"
    }

    for column, column_type in extra_columns.items():
        if column not in existing_columns:
            conn.execute(
                f"ALTER TABLE applications ADD COLUMN {column} {column_type}"
            )

    # Users
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Company job listings
    conn.execute("""
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            location TEXT,
            salary TEXT,
            job_type TEXT,
            requirements TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (company_id) REFERENCES users(id)
        )
    """)

    # Student job applications
    conn.execute("""
        CREATE TABLE IF NOT EXISTS job_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id INTEGER NOT NULL,
            student_id INTEGER NOT NULL,
            resume TEXT,
            status TEXT DEFAULT 'Applied',
            applied_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (job_id) REFERENCES jobs(id),
            FOREIGN KEY (student_id) REFERENCES users(id),
            UNIQUE(job_id, student_id)
        )
    """)

    # Interviews scheduled by companies for student applications
    conn.execute("""
        CREATE TABLE IF NOT EXISTS interviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER NOT NULL,
            company_id INTEGER NOT NULL,
            interview_date TEXT NOT NULL,
            interview_time TEXT NOT NULL,
            interview_round TEXT NOT NULL,
            meeting_link TEXT,
            notes TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (application_id) REFERENCES job_submissions(id),
            FOREIGN KEY (company_id) REFERENCES users(id)
        )
    """)

    # Add status to existing interview tables without deleting data.
    interview_columns = {
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(interviews)"
        ).fetchall()
    }

    if "status" not in interview_columns:
        conn.execute("""
            ALTER TABLE interviews
            ADD COLUMN status TEXT NOT NULL DEFAULT 'Scheduled'
        """)

    conn.commit()
    conn.close()


# ==================================================
# LOGIN REQUIRED
# ==================================================

def login_required(role=None):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))

            if role and session.get("role") != role:
                flash("You do not have permission to access this page.", "error")
                return redirect(url_for("home"))

            return function(*args, **kwargs)

        return wrapper

    return decorator


# ==================================================
# HOME
# ==================================================

@app.route("/")
def home():

    if "user_id" in session:

        if session.get("role") == "student":
            return redirect(url_for("student_dashboard"))

        if session.get("role") == "company":
            return redirect(url_for("company_dashboard"))

    return render_template("index.html")


# ==================================================
# REGISTRATION
# ==================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip().lower()

        if not name or not email or not password or not role:
            flash("Please fill in all required fields.", "error")
            return redirect(url_for("register"))

        if role not in ["student", "company"]:
            flash("Please select a valid account type.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()

        try:
            conn.execute("""
                INSERT INTO users (name, email, password, role)
                VALUES (?, ?, ?, ?)
            """, (name, email, hashed_password, role))

            conn.commit()

        except sqlite3.IntegrityError:
            flash("This email is already registered.", "error")
            return redirect(url_for("register"))

        finally:
            conn.close()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            if user["role"] == "student":
                return redirect(url_for("student_dashboard"))

            if user["role"] == "company":
                return redirect(url_for("company_dashboard"))

        flash("Invalid email or password.", "error")
        return redirect(url_for("login"))

    return render_template("login.html")


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))


# ==================================================
# STUDENT DASHBOARD
# ==================================================

@app.route("/student/dashboard")
@login_required("student")
def student_dashboard():

    conn = get_db_connection()

    application_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM job_submissions
        WHERE student_id = ?
    """, (session["user_id"],)).fetchone()["total"]

    conn.close()

    return render_template(
        "student_dashboard.html",
        name=session.get("name", "Student"),
        application_count=application_count
    )


# ==================================================
# STUDENT JOB BOARD
# ==================================================

@app.route("/student/jobs")
@login_required("student")
def student_jobs():

    search = request.args.get("search", "").strip()
    location = request.args.get("location", "").strip()
    job_type = request.args.get("job_type", "").strip()

    conn = get_db_connection()

    query = """
        SELECT
            jobs.*,
            users.name AS company_name,
            job_submissions.id AS submission_id
        FROM jobs
        JOIN users ON jobs.company_id = users.id
        LEFT JOIN job_submissions
            ON jobs.id = job_submissions.job_id
            AND job_submissions.student_id = ?
        WHERE users.role = 'company'
    """

    params = [session["user_id"]]

    if search:
        query += """
            AND (jobs.title LIKE ? OR users.name LIKE ?)
        """
        params.extend([f"%{search}%", f"%{search}%"])

    if location:
        query += " AND jobs.location LIKE ?"
        params.append(f"%{location}%")

    allowed_job_types = [
        "Full-time", "Part-time", "Internship", "Contract"
    ]

    if job_type in allowed_job_types:
        query += " AND jobs.job_type = ?"
        params.append(job_type)

    query += " ORDER BY jobs.created_at DESC"

    jobs = conn.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "student_jobs.html",
        jobs=jobs,
        search=search,
        location=location,
        job_type=job_type
    )


# ==================================================
# STUDENT APPLY FOR JOB
# ==================================================

@app.route(
    "/student/jobs/<int:job_id>/apply",
    methods=["POST"]
)
@login_required("student")
def apply_job(job_id):

    resume = request.files.get("resume")

    if not resume or not resume.filename:
        flash("Please upload your resume.", "error")
        return redirect(url_for("student_jobs"))

    filename = secure_filename(resume.filename)

    if not filename or "." not in filename:
        flash("Invalid resume file.", "error")
        return redirect(url_for("student_jobs"))

    extension = filename.rsplit(".", 1)[1].lower()

    if extension not in {"pdf", "doc", "docx"}:
        flash("Upload a PDF, DOC or DOCX resume.", "error")
        return redirect(url_for("student_jobs"))

    conn = get_db_connection()
    saved_path = None

    try:

        job = conn.execute(
            "SELECT id FROM jobs WHERE id = ?",
            (job_id,)
        ).fetchone()

        if job is None:
            flash("Job not found.", "error")
            return redirect(url_for("student_jobs"))

        existing = conn.execute("""
            SELECT id
            FROM job_submissions
            WHERE job_id = ? AND student_id = ?
        """, (job_id, session["user_id"])).fetchone()

        if existing:
            flash("You have already applied for this job.", "error")
            return redirect(url_for("student_applications"))

        unique_name = (
            f"{session['user_id']}_{uuid.uuid4().hex}.{extension}"
        )

        saved_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            unique_name
        )

        resume.save(saved_path)

        conn.execute("""
            INSERT INTO job_submissions (
                job_id,
                student_id,
                resume,
                status
            )
            VALUES (?, ?, ?, 'Applied')
        """, (
            job_id,
            session["user_id"],
            unique_name
        ))

        conn.commit()

        flash("Application submitted successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        if saved_path and os.path.exists(saved_path):
            os.remove(saved_path)

        flash("You have already applied for this job.", "error")

    finally:
        conn.close()

    return redirect(url_for("student_applications"))


# ==================================================
# STUDENT APPLICATIONS
# ==================================================

@app.route("/student/applications")
@login_required("student")
def student_applications():

    conn = get_db_connection()

    applications = conn.execute("""
        SELECT
            job_submissions.id AS submission_id,
            job_submissions.status,
            job_submissions.applied_at,
            jobs.title,
            jobs.location,
            jobs.salary,
            jobs.job_type,
            users.name AS company_name
        FROM job_submissions
        JOIN jobs ON job_submissions.job_id = jobs.id
        JOIN users ON jobs.company_id = users.id
        WHERE job_submissions.student_id = ?
        ORDER BY job_submissions.applied_at DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "student_applications.html",
        applications=applications,
        name=session.get("name", "Student")
    )


# ==================================================
# COMPANY DASHBOARD
# ==================================================

@app.route("/company/dashboard")
@login_required("company")
def company_dashboard():

    return render_template(
        "company_dashboard.html",
        name=session.get("name", "Company")
    )


# ==================================================
# CREATE JOB
# ==================================================

@app.route("/company/jobs/new", methods=["GET", "POST"])
@login_required("company")
def create_job():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        location = request.form.get("location", "").strip()
        salary = request.form.get("salary", "").strip()
        job_type = request.form.get("job_type", "").strip()
        requirements = request.form.get("requirements", "").strip()

        allowed_job_types = [
            "Full-time", "Part-time", "Internship", "Contract"
        ]

        if not title or not description:
            flash("Job title and description are required.", "error")
            return redirect(url_for("create_job"))

        if job_type not in allowed_job_types:
            flash("Please select a valid job type.", "error")
            return redirect(url_for("create_job"))

        conn = get_db_connection()

        try:
            conn.execute("""
                INSERT INTO jobs (
                    company_id,
                    title,
                    description,
                    location,
                    salary,
                    job_type,
                    requirements
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                session["user_id"],
                title,
                description,
                location,
                salary,
                job_type,
                requirements
            ))

            conn.commit()

        finally:
            conn.close()

        flash("Job published successfully!", "success")
        return redirect(url_for("company_dashboard"))

    return render_template("create_job.html")


# ==================================================
# MANAGE COMPANY JOBS
# ==================================================

@app.route("/company/jobs")
@login_required("company")
def manage_jobs():

    conn = get_db_connection()

    jobs = conn.execute("""
        SELECT *
        FROM jobs
        WHERE company_id = ?
        ORDER BY created_at DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "manage_jobs.html",
        jobs=jobs
    )


# ==================================================
# EDIT COMPANY JOB
# ==================================================

@app.route(
    "/company/jobs/<int:job_id>/edit",
    methods=["GET", "POST"]
)
@login_required("company")
def edit_job(job_id):

    conn = get_db_connection()

    job = conn.execute("""
        SELECT *
        FROM jobs
        WHERE id = ? AND company_id = ?
    """, (job_id, session["user_id"])).fetchone()

    if job is None:
        conn.close()
        return "Job not found or access denied.", 404

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        location = request.form.get("location", "").strip()
        salary = request.form.get("salary", "").strip()
        job_type = request.form.get("job_type", "").strip()
        requirements = request.form.get("requirements", "").strip()

        allowed_job_types = [
            "Full-time", "Part-time", "Internship", "Contract"
        ]

        if not title or not description:
            conn.close()
            flash("Job title and description are required.", "error")
            return redirect(url_for("edit_job", job_id=job_id))

        if job_type not in allowed_job_types:
            conn.close()
            flash("Please select a valid job type.", "error")
            return redirect(url_for("edit_job", job_id=job_id))

        conn.execute("""
            UPDATE jobs
            SET title = ?,
                description = ?,
                location = ?,
                salary = ?,
                job_type = ?,
                requirements = ?
            WHERE id = ? AND company_id = ?
        """, (
            title,
            description,
            location,
            salary,
            job_type,
            requirements,
            job_id,
            session["user_id"]
        ))

        conn.commit()
        conn.close()

        flash("Job updated successfully!", "success")
        return redirect(url_for("manage_jobs"))

    conn.close()

    return render_template(
        "edit_job.html",
        job=job
    )


# ==================================================
# DELETE COMPANY JOB
# ==================================================

@app.route(
    "/company/jobs/<int:job_id>/delete",
    methods=["POST"]
)
@login_required("company")
def delete_job(job_id):

    conn = get_db_connection()

    try:

        job = conn.execute("""
            SELECT id
            FROM jobs
            WHERE id = ? AND company_id = ?
        """, (job_id, session["user_id"])).fetchone()

        if job is None:
            flash("Job not found or access denied.", "error")
            return redirect(url_for("manage_jobs"))

        conn.execute("""
            DELETE FROM jobs
            WHERE id = ? AND company_id = ?
        """, (job_id, session["user_id"]))

        conn.commit()
        flash("Job deleted successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash(
            "This job has applications. It cannot be deleted yet.",
            "error"
        )

    finally:
        conn.close()

    return redirect(url_for("manage_jobs"))


# ==================================================
# COMPANY VIEW APPLICATIONS
# ==================================================

@app.route("/company/applications")
@login_required("company")
def company_applications():

    conn = get_db_connection()

    applications = conn.execute("""
        SELECT
            job_submissions.id AS application_id,
            job_submissions.resume,
            job_submissions.status,
            job_submissions.applied_at,
            users.name AS student_name,
            users.email AS student_email,
            jobs.title AS job_title,
            jobs.id AS job_id,
            jobs.location,
            jobs.salary,
            jobs.job_type
        FROM job_submissions
        JOIN jobs
            ON job_submissions.job_id = jobs.id
        JOIN users
            ON job_submissions.student_id = users.id
        WHERE jobs.company_id = ?
        ORDER BY job_submissions.applied_at DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "company_applications.html",
        applications=applications
    )


# ==================================================
# COMPANY UPDATE APPLICATION STATUS
# ==================================================

@app.route(
    "/company/applications/<int:application_id>/status",
    methods=["POST"]
)
@login_required("company")
def update_application_status(application_id):

    new_status = request.form.get("status", "").strip()

    allowed_statuses = {
        "Applied",
        "Shortlisted",
        "Rejected"
    }

    if new_status not in allowed_statuses:
        flash("Invalid application status.", "error")
        return redirect(url_for("company_applications"))

    conn = get_db_connection()

    result = conn.execute("""
        UPDATE job_submissions
        SET status = ?
        WHERE id = ?
        AND job_id IN (
            SELECT id
            FROM jobs
            WHERE company_id = ?
        )
    """, (
        new_status,
        application_id,
        session["user_id"]
    ))

    conn.commit()
    conn.close()

    if result.rowcount == 0:
        flash("Application not found.", "error")
    else:
        flash("Application status updated.", "success")

    return redirect(url_for("company_applications"))


# ==================================================
# COMPANY DOWNLOAD STUDENT RESUME
# ==================================================

@app.route(
    "/company/applications/<int:application_id>/resume"
)
@login_required("company")
def download_resume(application_id):

    conn = get_db_connection()

    application = conn.execute("""
        SELECT job_submissions.resume
        FROM job_submissions
        JOIN jobs
            ON job_submissions.job_id = jobs.id
        WHERE job_submissions.id = ?
        AND jobs.company_id = ?
    """, (
        application_id,
        session["user_id"]
    )).fetchone()

    conn.close()

    if not application or not application["resume"]:
        flash("Resume not found.", "error")
        return redirect(url_for("company_applications"))

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        application["resume"],
        as_attachment=True
    )


# ==================================================
# COMPANY SCHEDULE INTERVIEW
# ==================================================

@app.route(
    "/company/applications/<int:application_id>/schedule-interview",
    methods=["GET", "POST"]
)
@login_required("company")
def schedule_interview(application_id):

    conn = get_db_connection()

    application = conn.execute("""
        SELECT
            job_submissions.id AS application_id,
            users.name AS student_name,
            jobs.title AS job_title
        FROM job_submissions
        JOIN jobs ON job_submissions.job_id = jobs.id
        JOIN users ON job_submissions.student_id = users.id
        WHERE job_submissions.id = ?
          AND jobs.company_id = ?
    """, (application_id, session["user_id"])).fetchone()

    if application is None:
        conn.close()
        flash("Application not found or access denied.", "error")
        return redirect(url_for("company_applications"))

    if request.method == "POST":
        interview_date = request.form.get("interview_date", "").strip()
        interview_time = request.form.get("interview_time", "").strip()
        interview_round = request.form.get("interview_round", "").strip()
        meeting_link = request.form.get("meeting_link", "").strip()
        notes = request.form.get("notes", "").strip()

        if (
            not interview_date
            or not interview_time
            or not interview_round
            or not validate_date(interview_date)
            or not validate_time(interview_time)
        ):
            conn.close()
            flash("Enter a valid interview date, time and round.", "error")
            return redirect(
                url_for("schedule_interview", application_id=application_id)
            )

        conn.execute("""
            INSERT INTO interviews (
                application_id,
                company_id,
                interview_date,
                interview_time,
                interview_round,
                meeting_link,
                notes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            application_id,
            session["user_id"],
            interview_date,
            interview_time,
            interview_round,
            meeting_link,
            notes
        ))

        conn.commit()
        conn.close()

        flash("Interview scheduled successfully.", "success")
        return redirect(url_for("company_applications"))

    conn.close()

    return render_template(
        "schedule_interview.html",
        application=application
    )


# ==================================================
# COMPANY RESCHEDULE INTERVIEW
# ==================================================

@app.route(
    "/company/interviews/<int:interview_id>/edit",
    methods=["GET", "POST"]
)
@login_required("company")
def edit_interview(interview_id):

    conn = get_db_connection()

    interview = conn.execute("""
        SELECT
            interviews.*,
            users.name AS student_name,
            jobs.title AS job_title
        FROM interviews
        JOIN job_submissions
            ON interviews.application_id = job_submissions.id
        JOIN jobs
            ON job_submissions.job_id = jobs.id
        JOIN users
            ON job_submissions.student_id = users.id
        WHERE interviews.id = ?
          AND interviews.company_id = ?
    """, (interview_id, session["user_id"])).fetchone()

    if interview is None:
        conn.close()
        flash("Interview not found or access denied.", "error")
        return redirect(url_for("company_interviews"))

    if request.method == "POST":
        interview_date = request.form.get("interview_date", "").strip()
        interview_time = request.form.get("interview_time", "").strip()
        interview_round = request.form.get("interview_round", "").strip()
        meeting_link = request.form.get("meeting_link", "").strip()
        notes = request.form.get("notes", "").strip()

        if (
            not interview_date
            or not interview_time
            or not interview_round
            or not validate_date(interview_date)
            or not validate_time(interview_time)
        ):
            conn.close()
            flash("Enter a valid interview date, time and round.", "error")
            return redirect(
                url_for("edit_interview", interview_id=interview_id)
            )

        conn.execute("""
            UPDATE interviews
            SET interview_date = ?,
                interview_time = ?,
                interview_round = ?,
                meeting_link = ?,
                notes = ?
            WHERE id = ?
              AND company_id = ?
        """, (
            interview_date,
            interview_time,
            interview_round,
            meeting_link,
            notes,
            interview_id,
            session["user_id"]
        ))

        conn.commit()
        conn.close()

        flash("Interview rescheduled successfully.", "success")
        return redirect(url_for("company_interviews"))

    conn.close()

    return render_template(
        "edit_interview.html",
        interview=interview
    )



# ==================================================
# COMPANY CANCEL INTERVIEW
# ==================================================

@app.route(
    "/company/interviews/<int:interview_id>/cancel",
    methods=["POST"]
)
@login_required("company")
def cancel_interview(interview_id):

    conn = get_db_connection()

    result = conn.execute("""
        UPDATE interviews
        SET status = 'Cancelled'
        WHERE id = ?
          AND company_id = ?
          AND status = 'Scheduled'
    """, (interview_id, session["user_id"]))

    conn.commit()
    conn.close()

    if result.rowcount == 0:
        flash("Scheduled interview not found.", "error")
    else:
        flash("Interview cancelled successfully.", "success")

    return redirect(url_for("company_interviews"))


# ==================================================
# COMPANY VIEW SCHEDULED INTERVIEWS
# ==================================================

@app.route("/company/interviews")
@login_required("company")
def company_interviews():

    conn = get_db_connection()

    interviews = conn.execute("""
        SELECT
            interviews.*,
            users.name AS student_name,
            users.email AS student_email,
            jobs.title AS job_title
        FROM interviews
        JOIN job_submissions
            ON interviews.application_id = job_submissions.id
        JOIN jobs
            ON job_submissions.job_id = jobs.id
        JOIN users
            ON job_submissions.student_id = users.id
        WHERE interviews.company_id = ?
        ORDER BY interviews.interview_date ASC,
                 interviews.interview_time ASC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "company_interviews.html",
        interviews=interviews
    )


# ==================================================
# STUDENT VIEW SCHEDULED INTERVIEWS
# ==================================================

@app.route("/student/interviews")
@login_required("student")
def student_interviews():

    conn = get_db_connection()

    interviews = conn.execute("""
        SELECT
            interviews.*,
            jobs.title AS job_title,
            users.name AS company_name
        FROM interviews
        JOIN job_submissions
            ON interviews.application_id = job_submissions.id
        JOIN jobs
            ON job_submissions.job_id = jobs.id
        JOIN users
            ON interviews.company_id = users.id
        WHERE job_submissions.student_id = ?
          AND interviews.status = 'Scheduled'
        ORDER BY interviews.interview_date ASC,
                 interviews.interview_time ASC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "student_interviews.html",
        interviews=interviews,
        name=session.get("name", "Student")
    )


# ==================================================
# DATE AND TIME VALIDATION
# ==================================================

def validate_date(value):

    if not value:
        return True

    try:
        datetime.strptime(value, "%Y-%m-%d")
        return True

    except ValueError:
        return False


def validate_time(value):

    if not value:
        return True

    try:
        datetime.strptime(value, "%H:%M")
        return True

    except ValueError:
        return False


# ==================================================
# PERSONAL JOB TRACKER DASHBOARD
# ==================================================

@app.route("/dashboard")
@login_required("student")
def dashboard():

    search = request.args.get("search", "").strip()
    selected_status = request.args.get("status", "All")
    sort_by = request.args.get("sort", "newest")

    conn = get_db_connection()

    query = "SELECT * FROM applications WHERE 1=1"
    params = []

    if search:
        query += " AND (company LIKE ? OR role LIKE ?)"
        params.extend([
            f"%{search}%",
            f"%{search}%"
        ])

    allowed_statuses = [
        "Applied", "Interview", "Offer", "Rejected"
    ]

    if selected_status in allowed_statuses:
        query += " AND status = ?"
        params.append(selected_status)

    if sort_by == "oldest":
        query += " ORDER BY id ASC"
    else:
        query += " ORDER BY id DESC"

    applications = conn.execute(
        query,
        params
    ).fetchall()

    all_applications = conn.execute(
        "SELECT status FROM applications"
    ).fetchall()

    total = len(all_applications)

    applied = sum(
        1 for item in all_applications
        if item["status"] == "Applied"
    )

    interviews = sum(
        1 for item in all_applications
        if item["status"] == "Interview"
    )

    offers = sum(
        1 for item in all_applications
        if item["status"] == "Offer"
    )

    today = date.today().isoformat()

    upcoming_interviews = conn.execute("""
        SELECT *
        FROM applications
        WHERE interview_date IS NOT NULL
        AND interview_date != ''
        AND interview_date >= ?
        ORDER BY interview_date ASC, interview_time ASC
    """, (today,)).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        applications=applications,
        total=total,
        applied=applied,
        interviews=interviews,
        offers=offers,
        search=search,
        selected_status=selected_status,
        sort_by=sort_by,
        upcoming_interviews=upcoming_interviews
    )


# ==================================================
# ADD PERSONAL APPLICATION
# ==================================================

@app.route("/add")
@login_required("student")
def add_application():

    return render_template("add.html")


# ==================================================
# SAVE PERSONAL APPLICATION
# ==================================================

@app.route("/save", methods=["POST"])
@login_required("student")
def save_application():

    company = request.form.get("company", "").strip()
    role = request.form.get("role", "").strip()
    application_date = request.form.get("date", "").strip()
    status = request.form.get("status", "").strip()

    job_link = request.form.get("job_link", "").strip()
    salary = request.form.get("salary", "").strip()
    location = request.form.get("location", "").strip()
    notes = request.form.get("notes", "").strip()

    interview_date = request.form.get("interview_date", "").strip()
    interview_time = request.form.get("interview_time", "").strip()
    interview_round = request.form.get("interview_round", "").strip()
    meeting_link = request.form.get("meeting_link", "").strip()

    allowed_statuses = [
        "Applied", "Interview", "Offer", "Rejected"
    ]

    if (
        not company
        or not role
        or not application_date
        or status not in allowed_statuses
    ):
        flash("Please enter valid application details.", "error")
        return redirect(url_for("add_application"))

    if (
        not validate_date(application_date)
        or not validate_date(interview_date)
    ):
        flash("Please enter valid dates.", "error")
        return redirect(url_for("add_application"))

    if not validate_time(interview_time):
        flash("Please enter a valid interview time.", "error")
        return redirect(url_for("add_application"))

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO applications (
            company,
            role,
            date,
            status,
            job_link,
            salary,
            location,
            notes,
            interview_date,
            interview_time,
            interview_round,
            meeting_link
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        company,
        role,
        application_date,
        status,
        job_link,
        salary,
        location,
        notes,
        interview_date,
        interview_time,
        interview_round,
        meeting_link
    ))

    conn.commit()
    conn.close()

    flash("Application added successfully.", "success")

    return redirect(url_for("dashboard"))


# ==================================================
# EDIT PERSONAL APPLICATION
# ==================================================

@app.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required("student")
def edit_application(id):

    conn = get_db_connection()

    if request.method == "POST":

        company = request.form.get("company", "").strip()
        role = request.form.get("role", "").strip()
        application_date = request.form.get("date", "").strip()
        status = request.form.get("status", "").strip()

        job_link = request.form.get("job_link", "").strip()
        salary = request.form.get("salary", "").strip()
        location = request.form.get("location", "").strip()
        notes = request.form.get("notes", "").strip()

        interview_date = request.form.get("interview_date", "").strip()
        interview_time = request.form.get("interview_time", "").strip()
        interview_round = request.form.get("interview_round", "").strip()
        meeting_link = request.form.get("meeting_link", "").strip()

        allowed_statuses = [
            "Applied", "Interview", "Offer", "Rejected"
        ]

        if (
            not company
            or not role
            or not application_date
            or status not in allowed_statuses
        ):
            conn.close()
            flash("Please enter valid application details.", "error")
            return redirect(url_for("edit_application", id=id))

        if (
            not validate_date(application_date)
            or not validate_date(interview_date)
        ):
            conn.close()
            flash("Please enter valid dates.", "error")
            return redirect(url_for("edit_application", id=id))

        if not validate_time(interview_time):
            conn.close()
            flash("Please enter a valid interview time.", "error")
            return redirect(url_for("edit_application", id=id))

        conn.execute("""
            UPDATE applications
            SET company = ?,
                role = ?,
                date = ?,
                status = ?,
                job_link = ?,
                salary = ?,
                location = ?,
                notes = ?,
                interview_date = ?,
                interview_time = ?,
                interview_round = ?,
                meeting_link = ?
            WHERE id = ?
        """, (
            company,
            role,
            application_date,
            status,
            job_link,
            salary,
            location,
            notes,
            interview_date,
            interview_time,
            interview_round,
            meeting_link,
            id
        ))

        conn.commit()
        conn.close()

        flash("Application updated successfully.", "success")
        return redirect(url_for("dashboard"))

    application = conn.execute(
        "SELECT * FROM applications WHERE id = ?",
        (id,)
    ).fetchone()

    conn.close()

    if application is None:
        return "Application not found.", 404

    return render_template(
        "edit.html",
        application=application
    )


# ==================================================
# DELETE PERSONAL APPLICATION
# ==================================================

@app.route("/delete/<int:id>", methods=["POST"])
@login_required("student")
def delete_application(id):

    conn = get_db_connection()

    conn.execute(
        "DELETE FROM applications WHERE id = ?",
        (id,)
    )

    conn.commit()
    conn.close()

    flash("Application deleted successfully.", "success")

    return redirect(url_for("dashboard"))


# ==================================================
# RUN APPLICATION
# Keep this section at the very bottom.
# ==================================================

if __name__ == "__main__":
    initialize_database()
    app.run(debug=True)
