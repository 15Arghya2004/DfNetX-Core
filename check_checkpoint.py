#!/usr/bin/env python
import pickle
import hashlib
import os

checkpoint_path = r"C:\data\ml_engine\checkpoints\checkpoint_v1.0.0.pkl"
sha256_path = checkpoint_path + ".sha256"

print("Phase 3: Verify Checkpoints")
print("="*60)

# Check file existence
print(f"\n1. Checkpoint file exists: {os.path.exists(checkpoint_path)}")
print(f"2. SHA-256 sidecar exists: {os.path.exists(sha256_path)}")

if os.path.exists(checkpoint_path):
    # Get file size
    size_kb = os.path.getsize(checkpoint_path) / 1024
    print(f"3. Checkpoint file size: {size_kb:.2f} KB")
    
    # Verify checksum
    with open(checkpoint_path, 'rb') as f:
        content = f.read()
        computed_hash = hashlib.sha256(content).hexdigest()
    
    with open(sha256_path, 'r') as f:
        stored_hash = f.read().strip()
    
    print(f"\n4. SHA-256 Verification:")
    print(f"   Computed: {computed_hash}")
    print(f"   Stored:   {stored_hash}")
    print(f"   Match: {computed_hash == stored_hash}")
    
    # Try to deserialize
    print(f"\n5. Attempting to deserialize checkpoint...")
    try:
        with open(checkpoint_path, 'rb') as f:
            model_state = pickle.load(f)
        
        print(f"   ✓ Deserialization successful!")
        print(f"\n6. Checkpoint contents:")
        for key, val in model_state.items():
            if hasattr(val, '__class__'):
                print(f"   - {key}: {val.__class__.__name__}")
            else:
                print(f"   - {key}: {type(val).__name__}")
        
        # Verify key components exist
        print(f"\n7. Required components:")
        required = ['threat_classifier', 'risk_scorer', 'anomaly_detector', 'attack_predictor']
        for comp in required:
            exists = comp in model_state
            print(f"   - {comp}: {'✓ FOUND' if exists else '✗ MISSING'}")
            if exists and hasattr(model_state[comp], 'weights'):
                print(f"     (weights shape: {model_state[comp].weights.shape})")
    
    except Exception as e:
        print(f"   ✗ Deserialization FAILED: {e}")
else:
    print("Checkpoint file not found!")

print("\n" + "="*60)
print("Phase 3 Status: COMPLETE")
