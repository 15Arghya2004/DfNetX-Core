import ast
import sys
import pathlib
from collections import Counter

std = set(sys.stdlib_module_names)
std |= {
    'typing', 'typing_extensions', 'importlib', 'dataclasses', 'concurrent',
    'xml', 'http', 'urllib', 'email', 'zoneinfo', 'contextlib', 'asyncio',
    'distutils', 'unittest'
}
repo = pathlib.Path('.').resolve()
imports = Counter()
local_packages = {'dfnetx_core', 'scripts', 'validation', 'tmp', 'suricata'}
exclude = {
    'os', 'sys', 'json', 'time', 'threading', 'logging', 'pathlib', 'contextlib',
    'sqlite3', 'queue', 'math', 're', 'uuid', 'glob', 'fnmatch', 'shutil',
    'itertools', 'inspect', 'enum', 'pprint', 'subprocess', 'signal', 'typing',
    'datetime', 'http', 'threading', 'asyncio', 'collections', 'dataclasses',
    'pathlib', 'traceback', 'tempfile', 'builtins', 'warnings', 'importlib',
    'csv', 'email', 'urllib', 'pickle', 'argparse', 'functools', 'statistics',
    'weakref', 'types', 'pkgutil', 'site', 'numbers', 'getpass', 'select',
    'selectors', 'multiprocessing', 'concurrent', 'abc', 'decimal', 'heapq',
    'bisect', 'pprint', 'typing_extensions', 'ipaddress', 'socket', 'ssl',
    'platform', 'io', 'ctypes', 'copy', 'pydoc', 'textwrap', 'locale', 'resource',
    'gzip', 'bz2', 'lzma', 'tarfile', 'zipfile', 'venv', 'pkg_resources', 'atexit'
}

for path in repo.rglob('*.py'):
    try:
        src = path.read_text(encoding='utf-8')
    except Exception:
        continue
    try:
        tree = ast.parse(src)
    except SyntaxError:
        continue
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                root = n.name.split('.')[0]
                imports[root] += 1
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split('.')[0]
            imports[root] += 1

third_party = {
    k: v for k, v in imports.items()
    if k not in std and k not in exclude and k not in local_packages
}
print('Import roots detected:', len(third_party))
for k, v in sorted(third_party.items(), key=lambda x: (-x[1], x[0])):
    print(k, v)
