import sqlite3
import os

db_paths = {
    "events": "/data/events/events.db",
    "predictions": "/data/predictions/predictions.db",
    "investigations": "/data/investigations/investigations.db"
}

for name, path in db_paths.items():
    print(f"Database: {name} at {path}")
    if os.path.exists(path):
        conn = sqlite3.connect(path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [r[0] for r in cursor.fetchall()]
        print(f"  Tables: {tables}")
        for t in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {t};")
            count = cursor.fetchone()[0]
            print(f"    Table {t}: {count} records")
            if t == "alerts":
                cursor.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity;")
                print(f"      Alerts Severity breakdown: {cursor.fetchall()}")
        conn.close()
    else:
        print(f"  Database file DOES NOT EXIST")
