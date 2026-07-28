"""
scripts/cleanup_workspace.py
Pristine repository cleanup tool for DfNetX V10.
Removes all temporary review zip files, system generated text logs, and test data
from the SQLite databases to prepare the stack for production.
"""
import os
import sys
import shutil
import sqlite3

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dfnetx_core.config.settings import get_settings
from dfnetx_core.storage.event_store import get_event_store
from dfnetx_core.response_engine.soar_engine import get_soar_engine

def run_cleanup():
    print("[CLEANUP] Starting repository sanitation...")

    # 1. Clear database mock and testing logs
    settings = get_settings()
    settings.ensure_dirs()
    
    # Event Store Database
    db_store = get_event_store()
    print(f"[CLEANUP] Cleansing database: {db_store.db_path}")
    conn = db_store._connect()
    try:
        conn.execute("DELETE FROM raw_events")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM dlq_events")
        conn.execute("DELETE FROM correlation_chains")
        conn.execute("DELETE FROM timeline")
        conn.execute("DELETE FROM prediction")
        conn.execute("DELETE FROM iocs")
        conn.commit()
        print("[SUCCESS] Event store database cleared of test data.")
    except Exception as e:
        print(f"[ERROR] Cleaning event store: {e}")
    finally:
        conn.close()

    # SOAR Audit Database
    soar = get_soar_engine()
    print(f"[CLEANUP] Cleansing database: {soar.db_path}")
    soar_conn = soar._connect()
    try:
        soar_conn.execute("DELETE FROM soar_actions")
        soar_conn.commit()
        print("[SUCCESS] SOAR database cleared of test audit actions.")
    except Exception as e:
        print(f"[ERROR] Cleaning SOAR database: {e}")
    finally:
        soar_conn.close()

    # 2. Files and Directories to remove
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    
    # Review packages
    zip_files = [
        "review_pack_1.zip",
        "review_pack_2.zip",
        "review_pack_3.zip"
    ]
    
    # Temporary json metrics
    json_files = [
        "dashboard_health.json",
        "suricata_health.json",
        "wazuh_health.json",
        "run.log",
        "decoded.log"
    ]
    
    # Backup folders
    directories_to_remove = [
        os.path.join(root_dir, "suricata", "rules_backup")
    ]

    # Delete matching files
    for filename in os.listdir(root_dir):
        # Remove zip files
        if filename in zip_files:
            file_path = os.path.join(root_dir, filename)
            try:
                os.remove(file_path)
                print(f"[CLEANUP] Removed zip package: {filename}")
            except Exception as e:
                print(f"[ERROR] Failed removing {filename}: {e}")
                
        # Remove trace files (*_trace.txt and *_review.txt)
        elif filename.endswith("_trace.txt") or filename.endswith("_review.txt") or filename in json_files:
            file_path = os.path.join(root_dir, filename)
            try:
                os.remove(file_path)
                print(f"[CLEANUP] Removed trace/temp file: {filename}")
            except Exception as e:
                print(f"[ERROR] Failed removing {filename}: {e}")

    # Delete directories
    for dir_path in directories_to_remove:
        if os.path.exists(dir_path):
            try:
                shutil.rmtree(dir_path)
                print(f"[CLEANUP] Removed backup directory: {os.path.basename(dir_path)}")
            except Exception as e:
                print(f"[ERROR] Failed removing directory {dir_path}: {e}")

    print("[CLEANUP] sanitation completed successfully.")

if __name__ == "__main__":
    run_cleanup()
