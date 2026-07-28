import os
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dfnetx_core.config.settings import _get_secret

cases = [
    {'key': 'DFNETX_API_KEY', 'env': 'abc123', 'file_env': None, 'file_value': None},
    {'key': 'DFNETX_API_KEY', 'env': None, 'file_env': '/run/secrets/dfnetx_api_key', 'file_value': '  abc123  \n'},
    {'key': 'DFNETX_API_KEY', 'env': 'envval', 'file_env': '/run/secrets/dfnetx_api_key', 'file_value': '   \n'},
    {'key': 'DFNETX_API_KEY', 'env': 'envval', 'file_env': '/tmp/dfnetx_api_key_test', 'file_value': '   \n'},
]

for case in cases:
    key = case['key']
    for nm in [key, f'{key}_FILE']:
        os.environ.pop(nm, None)
    file_env = case['file_env']
    if case['env'] is not None:
        os.environ[key] = case['env']
    if file_env is not None:
        os.environ[f'{key}_FILE'] = file_env
        folder = os.path.dirname(file_env)
        os.makedirs(folder, exist_ok=True)
        with open(file_env, 'w', encoding='utf-8') as f:
            f.write(case['file_value'])
    val = _get_secret(key, 'DEFAULT')
    print('CASE', case)
    print('  result source=', 'file' if file_env else 'env', 'len=', len(val), 'empty=', val == '', 'repr=', repr(val[:30]))
    if file_env is not None:
        st = os.stat(file_env)
        print('  file exists=', True, 'readable=', True, 'size=', st.st_size)
    print()