import requests
base='http://127.0.0.1:8000'
headers={'X-API-Key':'testkey'}
for path, payload in [
    ('/api/v1/incidents/INC-TEST-1/assign?assignee=analyst-01', None),
    ('/api/v1/soar/execute?action_type=block_ip&target=1.2.3.4&incident_id=INC-TEST-1', None),
]:
    try:
        r = requests.post(base+path, headers=headers, timeout=20)
        print(path, r.status_code, r.text[:1200])
    except Exception as e:
        print(path, 'ERR', e)
