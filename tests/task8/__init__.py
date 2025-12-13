import os
import tempfile

log = os.path.join(tempfile.gettempdir(), 'fixed8.log')
if (os.path.exists(log)):
    os.remove(log)