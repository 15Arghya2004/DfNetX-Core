import json, requests
BASE='http://localhost:8000'
API=f'{BASE}/api/v1'
API_KEY='testkey'
# auth
r = requests.post(f'{API}/admin/auth/token', headers={'X-API-Key': API_KEY}, timeout=10)
print('AUTH', r.status_code, r.text)
token = r.json()['access_token']
headers = {'Authorization': f'Bearer {token}'}
# incident id
r = requests.get(f'{API}/dashboard/investigations', headers=headers, timeout=10)
print('INV_LIST', r.status_code)
obj = r.json()
inc = obj['investigations'][0]['incident_id'] if obj.get('investigations') else None
print('INC', inc)
# assign
r = requests.post(f'{API}/incidents/{inc}/assign', params={'assignee':'analyst_bob'}, headers=headers, timeout=10)
print('ASSIGN', r.status_code, r.text)
# export noauth
r = requests.get(f'{API}/incidents/{inc}/export/json', timeout=10)
print('EXPORT_NOAUTH', r.status_code, r.text[:500])
# soars
r = requests.post(f'{API}/soar/execute', params={'action_type':'block_ip','target':'203.0.113.42','incident_id':inc}, headers=headers, timeout=10)
print('SOAR_AUTH', r.status_code, r.text)
r = requests.post(f'{API}/soar/execute', params={'action_type':'block_ip','target':'1.2.3.4','incident_id':'X'}, timeout=10)
print('SOAR_NOAUTH', r.status_code, r.text[:500])
# prediction overview
r = requests.get(f'{API}/dashboard/prediction-overview', headers=headers, timeout=10)
print('PRED', r.status_code, r.text)
# mitre
r = requests.get(f'{API}/dashboard/mitre', headers=headers, timeout=10)
print('MITRE', r.status_code, r.text)
# incident detail
r = requests.get(f'{API}/incidents/{inc}', headers=headers, timeout=10)
print('INC_DETAIL', r.status_code, r.text)
