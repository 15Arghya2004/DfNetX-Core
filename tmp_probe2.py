import requests
base='http://127.0.0.1:8000'
keys=['testkey','change-me-strong-random-key']
for key in keys:
    headers={'X-API-Key': key}
    for path, method, payload in [
        ('/api/v1/incidents/INC-TEST-1/assign', 'post', {'assignee':'analyst-01'}),
        ('/api/v1/soar/execute', 'post', {'action_type':'block_ip','target':'1.2.3.4','incident_id':'INC-TEST-1'}),
    ]:
        try:
            r = requests.request(method, base+path, headers=headers, data=payload, timeout=15)
            print(key, path, r.status_code, r.text[:800])
        except Exception as e:
            print(key, path, 'ERR', e)
    try:
        r = requests.post(base+'/api/v1/admin/auth/token', headers=headers, timeout=15)
        print(key, '/auth/token', r.status_code, r.text[:800])
    except Exception as e:
        print(key, '/auth/token ERR', e)
