from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import os
os.environ['DATA_DIR']='tmp/runtime_verify'
from dfnetx_core.config.settings import get_settings
from dfnetx_core.storage.event_store import get_event_store
settings=get_settings(); settings.ensure_dirs()
db=get_event_store()
print('Investigations:', db.get_investigations())
print('Predictions:', db.get_mitre_hits())
