
import sqlite3
import os

DATABASE = os.path.join("reports", "security_logs.db")


def get_connection():

    os.makedirs("reports", exist_ok=True)

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_connection()
    cursor = connection.cursor()

    # Login Events Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            line_number INTEGER,
            timestamp TEXT,
            event TEXT,
            username TEXT,
            ip_address TEXT
        )
    """)

    # Security Alerts Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            alert_type TEXT,
            severity TEXT,
            failed_attempts INTEGER,
            time_window TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            mitre_id TEXT,
            mitre_name TEXT,
            mitre_tactic TEXT,
            mitre_url TEXT
        )
    """)

    # Upgrade existing database safely
    existing_columns = {
        column["name"]
        for column in cursor.execute(
            "PRAGMA table_info(security_alerts)"
        ).fetchall()
    }

    new_columns = {
        "mitre_id": "TEXT",
        "mitre_name": "TEXT",
        "mitre_tactic": "TEXT",
        "mitre_url": "TEXT"
    }

    for column_name, column_type in new_columns.items():

        if column_name not in existing_columns:

            cursor.execute(
                f"ALTER TABLE security_alerts "
                f"ADD COLUMN {column_name} {column_type}"
            )

    connection.commit()
    connection.close()


def save_login_events(log_results):

    connection = get_connection()
    cursor = connection.cursor()

    new_records = 0

    for event in log_results:

        cursor.execute("""
            SELECT id FROM login_events
            WHERE line_number = ?
            AND timestamp = ?
            AND event = ?
            AND username = ?
            AND ip_address = ?
        """, (
            event["line"],
            event["timestamp"],
            event["event"],
            event["username"],
            event["ip"]
        ))

        existing_record = cursor.fetchone()

        if existing_record is None:

            cursor.execute("""
                INSERT INTO login_events (
                    line_number,
                    timestamp,
                    event,
                    username,
                    ip_address
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                event["line"],
                event["timestamp"],
                event["event"],
                event["username"],
                event["ip"]
            ))

            new_records += 1

    connection.commit()
    connection.close()

    return new_records


def save_security_alerts(alerts):

    connection = get_connection()
    cursor = connection.cursor()

    new_alerts = 0

    for alert in alerts:

        mitre_id = alert.get("mitre_id")
        mitre_name = alert.get("mitre_name")
        mitre_tactic = alert.get("mitre_tactic")
        mitre_url = alert.get("mitre_url")

        cursor.execute("""
            SELECT id FROM security_alerts
            WHERE ip_address = ?
            AND alert_type = ?
            AND severity = ?
            AND failed_attempts = ?
            AND time_window = ?
        """, (
            alert["ip"],
            alert["alert"],
            alert["severity"],
            alert["failed_attempts"],
            alert["time_window"]
        ))

        existing_alert = cursor.fetchone()

        if existing_alert is None:

            cursor.execute("""
                INSERT INTO security_alerts (
                    ip_address,
                    alert_type,
                    severity,
                    failed_attempts,
                    time_window,
                    mitre_id,
                    mitre_name,
                    mitre_tactic,
                    mitre_url
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["ip"],
                alert["alert"],
                alert["severity"],
                alert["failed_attempts"],
                alert["time_window"],
                mitre_id,
                mitre_name,
                mitre_tactic,
                mitre_url
            ))

            new_alerts += 1

    connection.commit()
    connection.close()

    return new_alerts


if __name__ == "__main__":

    initialize_database()

    print("SQLite database initialized successfully!")
    print("MITRE ATT&CK database migration completed!")
