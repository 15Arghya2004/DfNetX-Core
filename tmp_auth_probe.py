import requests
base='http://127.0.0.1:8000'
for path in ['/api/v1/dashboard/investigations','/api/v1/incidents/does-not-matter/export/json']:
    r=requests.get(base+path, timeout=20)
    print(path, 'status=', r.status_code)
    print(r.text[:1000])
    print('---')
