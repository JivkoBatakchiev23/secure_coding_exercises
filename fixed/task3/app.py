import glob
import subprocess


def compress(pattern, out='out.tar.gz'):
    forbidden = [';', '&', '|', '$', '`', '>', '<', '\n', '\r', '%', '!', '^']

    if any(char in pattern for char in forbidden):
        return 1

    files = glob.glob(pattern)

    if not files:
        return 1

    result = subprocess.run(
        ['tar', '-czf', out, '--', *files],
        check=False
    )

    return result.returncode