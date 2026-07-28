import requests
base='http://127.0.0.1:8000'
for p in ['/api/v1/soar/','/api/v1/soar/audit']:
    r=requests.get(base+p, timeout=20)
    print(p, r.status_code, r.text[:1200])
