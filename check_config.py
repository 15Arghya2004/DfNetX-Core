#!/usr/bin/env python
import os
from dfnetx_core.config.settings import get_settings
from dfnetx_core.ml_engine.config import ML_DIR, CHECKPOINT_DIR, REGISTRY_DB_PATH

print("Phase 4: Verify Configuration Paths")
print("="*60)

settings = get_settings()

print(f"\n1. Environment Variables:")
print(f"   DATA_DIR env var: {os.getenv('DATA_DIR', 'NOT SET')}")
print(f"   PYTHONPATH: {os.getenv('PYTHONPATH', 'NOT SET')}")

print(f"\n2. Settings Configuration:")
print(f"   settings.DATA_DIR: {settings.DATA_DIR}")
print(f"   settings.DATA_DIR exists: {os.path.exists(settings.DATA_DIR)}")

print(f"\n3. ML Engine Paths:")
print(f"   ML_DIR: {ML_DIR}")
print(f"   ML_DIR exists: {os.path.exists(ML_DIR)}")
print(f"   ML_DIR is dir: {os.path.isdir(ML_DIR)}")

print(f"\n   CHECKPOINT_DIR: {CHECKPOINT_DIR}")
print(f"   CHECKPOINT_DIR exists: {os.path.exists(CHECKPOINT_DIR)}")
print(f"   CHECKPOINT_DIR is dir: {os.path.isdir(CHECKPOINT_DIR)}")

print(f"\n   REGISTRY_DB_PATH: {REGISTRY_DB_PATH}")
print(f"   REGISTRY_DB_PATH exists: {os.path.exists(REGISTRY_DB_PATH)}")

# Check what's actually in the directories
print(f"\n4. Directory Contents:")
if os.path.exists(ML_DIR):
    items = os.listdir(ML_DIR)
    print(f"   Items in ML_DIR ({len(items)}):")
    for item in items:
        full_path = os.path.join(ML_DIR, item)
        if os.path.isdir(full_path):
            subcount = len(os.listdir(full_path))
            print(f"     [DIR]  {item}/ ({subcount} items)")
        else:
            size = os.path.getsize(full_path)
            print(f"     [FILE] {item} ({size} bytes)")

print(f"\n5. Critical Path Validation:")
critical_paths = {
    "ML Registry DB": REGISTRY_DB_PATH,
    "Checkpoint v1.0.0": os.path.join(CHECKPOINT_DIR, "checkpoint_v1.0.0.pkl"),
    "Checkpoint Sidecar": os.path.join(CHECKPOINT_DIR, "checkpoint_v1.0.0.pkl.sha256"),
    "Features DB": os.path.join(ML_DIR, "features.db"),
}

all_ok = True
for name, path in critical_paths.items():
    exists = os.path.exists(path)
    status = "✓ FOUND" if exists else "✗ MISSING"
    print(f"   {name}: {status}")
    if not exists:
        all_ok = False

print(f"\n6. Overall Configuration Status:")
if all_ok and os.path.exists(ML_DIR) and os.path.isdir(CHECKPOINT_DIR):
    print("   ✓ ALL PATHS VALID AND ACCESSIBLE")
else:
    print("   ✗ CONFIGURATION ISSUES DETECTED")

print("\n" + "="*60)
print("Phase 4 Status: COMPLETE")
