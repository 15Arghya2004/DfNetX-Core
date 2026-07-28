#!/usr/bin/env python
import sqlite3
import os

db_path = r"C:\data\ml_engine\registry.db"

if not os.path.exists(db_path):
    print(f"Registry DB not found at {db_path}")
else:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    
    # Get all models
    c.execute('SELECT * FROM model_registry')
    rows = c.fetchall()
    print(f'Total models in registry: {len(rows)}')
    print('\nAll models:')
    for row in rows:
        print(f"  Version: {row['version']}")
        print(f"    Active: {row['active']}")
        print(f"    Deployment State: {row['deployment_state']}")
        print(f"    Trained At: {row['trained_at']}")
        print(f"    Checkpoint Path: {row['checkpoint_path']}")
        print()
    
    # Get active model
    c.execute('SELECT * FROM model_registry WHERE active=1')
    active = c.fetchone()
    
    print("\n" + "="*60)
    if active:
        print("ACTIVE MODEL FOUND:")
        print(f"  Version: {active['version']}")
        print(f"  Algorithm: {active['algorithm']}")
        print(f"  Feature Schema: {active['feature_schema_ver']}")
        print(f"  Checkpoint: {active['checkpoint_path']}")
        print(f"  Deployment State: {active['deployment_state']}")
        print(f"  Metrics: {active['metrics']}")
    else:
        print("NO ACTIVE MODEL FOUND IN REGISTRY!")
    
    conn.close()
