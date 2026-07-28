import sqlite3
import os
import sys

# Add workspace root to sys.path
sys.path.append(os.getcwd())

from dfnetx_core.config.settings import get_settings
settings = get_settings()

db_paths = {
    "events": settings.events_db,
    "predictions": settings.predictions_db,
    "investigations": settings.investigations_db
}

for name, path in db_paths.items():
    print(f"Checking database {name} at: {path}")
    if os.path.exists(path):
        conn = sqlite3.connect(path)
        cursor = conn.cursor()
        # list all tables
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [r[0] for r in cursor.fetchall()]
        print(f"  Tables: {tables}")
        for t in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {t};")
            count = cursor.fetchone()[0]
            print(f"    Table {t}: {count} records")
        conn.close()
    else:
        print(f"  Database file DOES NOT EXIST")
