import os, sys, json, time, requests, websocket, threading
BASE='http://localhost:8000'
API=f'{BASE}/api/v1'
API_KEY='testkey'
frames=[]

def ws_worker():
    ws = websocket.create_connection('ws://localhost:8000/ws/live')
    ws.send(json.dumps({'action':'ping'}))
    for _ in range(5):
        try:
            msg = ws.recv()
            frames.append(msg)
        except Exception as e:
            frames.append(str(e))
            break
    ws.close()

r = requests.get(f'{API}/admin/ready', timeout=10)
print('READY', r.status_code, r.text)
r = requests.post(f'{API}/admin/auth/token', headers={'X-API-Key': API_KEY}, timeout=10)
print('AUTH', r.status_code, r.text)
if r.status_code != 200:
    raise SystemExit(1)
token=r.json()['access_token']
headers={'Authorization': f'Bearer {token}'}
payload={'event': {
    'timestamp': '2026-07-28T02:20:00Z',
    'event_type': 'alert',
    'src_ip': '203.0.113.111',
    'dest_ip': '10.0.0.5',
    'severity': 'high',
    'source_type': 'suricata',
    'alert': {
        'signature': 'LIVE VALIDATION EVENT',
        'signature_id': 9999999,
        'category': 'Live Validation',
        'severity': 1,
        'mitre': {'technique_id':'T1046','technique':'Network Service Discovery','tactic':'Discovery'}
    }
}}
thread = threading.Thread(target=ws_worker, daemon=True)
thread.start()
time.sleep(0.4)
r = requests.post(f'{API}/threat/events/ingest', headers=headers, json=payload, timeout=15)
print('INGEST', r.status_code, r.text)
for _ in range(8):
    time.sleep(1)
    if len(frames) >= 2:
        break
thread.join(timeout=5)
for path in ['/dashboard/metrics','/dashboard/alerts','/dashboard/investigations','/dashboard/prediction-overview','/dashboard/attack-progression','/dashboard/mitre','/dashboard/knowledge-panel/SKB-RECON-001']:
    try:
        rp = requests.get(f'{API}{path}', headers=headers, timeout=10)
        print(path.upper(), rp.status_code, rp.text[:800])
    except Exception as e:
        print(path.upper(), 'ERR', e)
for u in [BASE+'/', BASE+'/dashboard/index.html']:
    try:
        rr = requests.get(u, timeout=10)
        print('ROOT', u, rr.status_code, rr.text[:120].replace('\n',' '))
    except Exception as e:
        print('ROOT', u, 'ERR', e)
print('WS_FRAMES')
for i, f in enumerate(frames):
    print(i, f)
