import requests
base='http://127.0.0.1:8000'
paths=['/ready','/','/api/v1/dashboard/metrics','/api/v1/dashboard/investigations','/api/v1/incidents/INC-TEST-1/assign?assignee=analyst-01','/api/v1/soar/execute?action_type=block_ip&target=1.2.3.4&incident_id=INC-TEST-1']
for p in paths:
    try:
        r=requests.get(base+p, timeout=10)
        print(p, r.status_code, r.text[:500])
    except Exception as e:
        print(p, 'ERR', e)
try:
    r=requests.post(base+'/api/v1/admin/auth/token', json={'username':'admin','password':'admin'}, timeout=10)
    print('token', r.status_code, r.text[:500])
except Exception as e:
    print('token ERR', e)
