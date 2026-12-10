
import logging
import tempfile
from pathlib import Path


def _log_path(filename):
    base = Path(tempfile.gettempdir())
    base.mkdir(parents=True, exist_ok=True)
    return str(base / filename)


logger = logging.getLogger('fixed8')

if not logger.handlers:
    handler = logging.FileHandler(
        _log_path('fixed8.log'),
        encoding='utf-8'
    )
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def process_login(username, password):
    logger.info(
        'login attempt: username=%s password=***',
        username
    )
    return username == 'alice' and password == 'alicepass'
