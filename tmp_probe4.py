import requests, time, json
base='http://127.0.0.1:8000'
headers={'X-API-Key':'testkey'}
evt={'timestamp':'2026-07-28T00:05:00Z','event_type':'alert','src_ip':'203.0.113.55','dest_ip':'10.0.0.20','severity':'high','source_type':'suricata','alert':{'signature':'PROBE EVENT','signature_id':999998,'category':'test','severity':1,'mitre':{'technique_id':'T1046','technique':'Network Service Discovery','tactic':'Discovery'}}}
for i in range(3):
    r=requests.post(base+'/api/v1/threat/events/ingest', headers=headers, json={'event':evt}, timeout=15)
    print('ingest', i, r.status_code, r.text)
    time.sleep(1)
for path in ['/api/v1/dashboard/metrics','/api/v1/dashboard/alerts','/api/v1/dashboard/investigations','/api/v1/dashboard/mitre']:
    r=requests.get(base+path, headers=headers, timeout=15)
    print(path, r.status_code, r.text[:1000])
