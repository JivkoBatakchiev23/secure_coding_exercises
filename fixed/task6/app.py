
import os


def write_if_safe(path, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    fd = os.open(path, flags, 0o600)

    with os.fdopen(fd, 'w', encoding='utf-8') as file:
        file.write(content)
