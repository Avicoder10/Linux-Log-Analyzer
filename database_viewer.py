
import sqlite3

DATABASE = "reports/security_logs.db"

connection = sqlite3.connect(DATABASE)
cursor = connection.cursor()

print("\n===== LOGIN EVENTS =====")

cursor.execute("SELECT * FROM login_events")
for row in cursor.fetchall():
    print(row)

print("\n===== SECURITY ALERTS =====")

cursor.execute("SELECT * FROM security_alerts")
for row in cursor.fetchall():
    print(row)

connection.close()
