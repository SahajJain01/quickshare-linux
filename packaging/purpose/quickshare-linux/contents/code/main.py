#!/usr/bin/python3 -I
"""KF6 Purpose Export: stage local files, never initiate a transfer."""
import argparse
import io
import json
from pathlib import Path
import socket
import stat
import subprocess
from urllib.parse import urlsplit, unquote


def take(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError
    return data


def item(stream, depth=0):
    # Purpose transmits a definite-length Qt CBOR map of strings and arrays.
    if depth > 5:
        raise ValueError
    kind, n = divmod(take(stream, 1)[0], 32)
    if n >= 28:
        raise ValueError
    if n >= 24:
        n = int.from_bytes(take(stream, 1 << (n - 24)), 'big')
    if kind == 3 and n <= 262144:
        return take(stream, n).decode('utf-8')
    if kind == 4 and n <= 32:
        return [item(stream, depth+1) for _ in range(n)]
    if kind == 5 and n <= 32:
        fields = {}
        for _ in range(n):
            key = item(stream, depth+1)
            if not isinstance(key, str) or key in fields:
                raise ValueError
            fields[key] = item(stream, depth+1)
        return fields
    raise ValueError


def paths(data):
    stream = io.BytesIO(data)
    info = item(stream)
    if stream.read(1) or not isinstance(info, dict):
        raise ValueError
    urls = info.get('urls')
    if not isinstance(urls, list) or not 1 <= len(urls) <= 32:
        raise ValueError
    files = []
    for url in urls:
        if not isinstance(url, str) or any(ord(c) < 32 for c in url):
            raise ValueError
        parts = urlsplit(url)
        if parts.scheme != 'file' or parts.netloc or parts.query or parts.fragment:
            raise ValueError
        path = Path(unquote(parts.path, errors='strict'))
        if not path.is_absolute() or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError
        files.append(str(path))
    return files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--pluginType', required=True)
    opts, _ = parser.parse_known_args()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(opts.server)
        try:
            with sock.makefile('rb') as stream:
                size = int(stream.readline(12))
                if opts.pluginType != 'Export' or not 0 < size <= 262144:
                    raise ValueError
                files = paths(take(stream, size))
            subprocess.Popen([str(Path.home()/'.local/bin/quickshare-linux'), '--', *files],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
            result = {'output': {}, 'percent': 100}
        except (ValueError, OSError):
            result = {'error': 1, 'errorText': 'Quick Share needs 1–32 regular local files.'}
        sock.sendall(json.dumps(result).encode()+b'\n')


if __name__ == '__main__':
    main()
