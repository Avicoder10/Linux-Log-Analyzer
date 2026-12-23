
from flask import (
    Flask,
    render_template,
    jsonify,
    send_file,
    request,
    redirect,
    url_for,
    flash
)

from werkzeug.utils import secure_filename

from log_analyzer import analyze_log

from detection_engine import (
    detect_brute_force,
    detect_success_after_failures,
    detect_password_spraying,
    get_ip_statistics
)

from database import (
    initialize_database,
    save_login_events,
    save_security_alerts,
    get_connection
)

from report_generator import generate_security_report

import os


app = Flask(__name__)

# Flask Upload Configuration
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "local-development-secret"
)

UPLOAD_FOLDER = os.path.join("logs", "uploads")
ALLOWED_EXTENSIONS = {"log", "txt"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


# Log File Configuration
DEFAULT_LOG_FILE = os.path.join("logs", "sample_auth.log")

LOG_FILE = os.environ.get(
    "AUTH_LOG_PATH",
    DEFAULT_LOG_FILE
)

ACTIVE_LOG_FILE = LOG_FILE


# Initialize SQLite database
initialize_database()


def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def get_database_history():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM login_events")
    total_logins = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM security_alerts")
    total_alerts = cursor.fetchone()[0]

    cursor.execute("""
        SELECT * FROM security_alerts
        ORDER BY id DESC
    """)

    alert_history = [dict(row) for row in cursor.fetchall()]

    connection.close()

    return total_logins, total_alerts, alert_history


def get_dashboard_data():

    log_results = analyze_log(ACTIVE_LOG_FILE)

    alerts = detect_brute_force(log_results)

    suspicious_logins = detect_success_after_failures(log_results)
    alerts.extend(suspicious_logins)

    spraying_alerts = detect_password_spraying(log_results)
    alerts.extend(spraying_alerts)

    save_login_events(log_results)
    save_security_alerts(alerts)

    ip_stats = get_ip_statistics(log_results)

    failed_count = sum(
        1 for event in log_results
        if event["event"] == "Failed Login"
    )

    success_count = sum(
        1 for event in log_results
        if event["event"] == "Successful Login"
    )

    total_logins, total_alerts, alert_history = get_database_history()

    return {
        "logs": log_results,
        "alerts": alerts,
        "failed_count": failed_count,
        "success_count": success_count,
        "ip_stats": ip_stats,
        "log_source": ACTIVE_LOG_FILE,
        "total_logins": total_logins,
        "total_alerts": total_alerts,
        "alert_history": alert_history
    }


@app.route("/")
def dashboard():

    if not os.path.isfile(ACTIVE_LOG_FILE):
        return f"Error: Log file not found: {ACTIVE_LOG_FILE}", 404

    if not os.access(ACTIVE_LOG_FILE, os.R_OK):
        return f"Error: Permission denied: {ACTIVE_LOG_FILE}", 403

    data = get_dashboard_data()

    return render_template(
        "index.html",
        **data
    )


# Live Monitoring API
@app.route("/api/monitor")
def live_monitor():

    if not os.path.isfile(ACTIVE_LOG_FILE):
        return jsonify({"error": "Log file not found"}), 404

    if not os.access(ACTIVE_LOG_FILE, os.R_OK):
        return jsonify({"error": "Permission denied"}), 403

    try:
        data = get_dashboard_data()
        return jsonify(data)

    except Exception as error:
        return jsonify({"error": str(error)}), 500


# Log File Upload Route
@app.route("/upload-log", methods=["POST"])
def upload_log():

    global ACTIVE_LOG_FILE

    if "logfile" not in request.files:
        flash("No file selected.", "error")
        return redirect(url_for("dashboard"))

    file = request.files["logfile"]

    if file.filename == "":
        flash("Please select a file.", "error")
        return redirect(url_for("dashboard"))

    if not allowed_file(file.filename):
        flash("Only .log and .txt files are allowed.", "error")
        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename)

    if not filename:
        flash("Invalid filename.", "error")
        return redirect(url_for("dashboard"))

    try:
        file.stream.seek(0, os.SEEK_END)
        file_size = file.stream.tell()
        file.stream.seek(0)

        if file_size == 0:
            flash("Empty files are not allowed.", "error")
            return redirect(url_for("dashboard"))

        if file_size > 2 * 1024 * 1024:
            flash("File size must be below 2 MB.", "error")
            return redirect(url_for("dashboard"))

        upload_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            filename
        )

        file.save(upload_path)

        # Switch dashboard to uploaded log file
        ACTIVE_LOG_FILE = upload_path

        flash("Log file uploaded and selected successfully!", "success")

    except Exception:
        app.logger.exception("Log upload failed")
        flash("File upload failed.", "error")

    return redirect(url_for("dashboard"))


# PDF Security Report Download
@app.route("/download-report")
def download_report():

    if not os.path.isfile(ACTIVE_LOG_FILE):
        return "Error: Log file not found", 404

    try:
        data = get_dashboard_data()

        report_path = generate_security_report(data)

        return send_file(
            report_path,
            as_attachment=True,
            download_name="Linux_Security_Report.pdf",
            mimetype="application/pdf"
        )

    except Exception as error:
        app.logger.exception("PDF report generation failed")
        return f"PDF generation failed: {error}", 500


if __name__ == "__main__":
    app.run(debug=True)
