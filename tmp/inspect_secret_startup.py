import os
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ['DFNETX_API_KEY'] = 'abc123'
os.environ['JWT_SECRET_KEY'] = 'def456'
os.environ['DFNETX_AUTH_ENABLED'] = 'true'
print('ENV DFNETX_API_KEY', os.environ.get('DFNETX_API_KEY'))
print('ENV JWT_SECRET_KEY', os.environ.get('JWT_SECRET_KEY'))
from dfnetx_core.config.startup import validate_environment
print(validate_environment())
