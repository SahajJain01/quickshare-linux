#!/usr/bin/env python3
"""Assemble a host-specific, no-install bundle from this checkout and its venv."""
import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ('cffi', 'cryptography', 'google', 'ifaddr', 'pycparser', 'tqdm', 'zeroconf')
DISTS = ('cffi-2.1.1', 'cryptography-51.0.1', 'ifaddr-0.2.0', 'protobuf-7.37.0', 'pycparser-3.12', 'tqdm-4.70.2', 'zeroconf-0.154.1')


def ignored(_directory, names):
    return [n for n in names if n == '__pycache__' or n.endswith(('.pyc', '.pyo')) or n.startswith('.')]


def build(destination):
    site = ROOT / '.venv' / 'lib' / f'python{sys.version_info.major}.{sys.version_info.minor}' / 'site-packages'
    inputs = [ROOT / 'src' / n for n in ('qsdesktop', 'quickshare')]
    inputs += [site / n for n in PACKAGES]
    inputs += [site / (n + '.dist-info') for n in DISTS]
    extensions = list(site.glob('_cffi_backend*.so'))
    if any(not p.is_dir() for p in inputs) or len(extensions) != 1:
        raise RuntimeError('Missing expected local source or dependency files; use the host Python matching .venv.')
    if destination.exists() or destination.is_symlink():
        raise RuntimeError('Destination already exists; choose a new path.')
    destination.mkdir(parents=True)
    try:
        app, vendor = destination / 'app', destination / 'vendor'
        app.mkdir(); vendor.mkdir()
        for path in inputs[:2]:
            shutil.copytree(path, app / path.name, ignore=ignored, symlinks=False)
        for path in inputs[2:2 + len(PACKAGES)]:
            shutil.copytree(path, vendor / path.name, ignore=ignored, symlinks=False)
        shutil.copy2(extensions[0], vendor / extensions[0].name)
        for path in inputs[2 + len(PACKAGES):]:
            target = vendor / path.name
            target.mkdir()
            for name in ('METADATA', 'WHEEL', 'LICENSE', 'LICENSE.txt', 'licenses'):
                source = path / name
                if source.is_dir():
                    shutil.copytree(source, target / name, ignore=ignored)
                elif source.is_file():
                    shutil.copy2(source, target / name)
        licenses = destination / 'licenses'
        licenses.mkdir()
        shutil.copy2(ROOT / 'LICENSE', licenses / 'LICENSE')
        shutil.copytree(ROOT / 'third_party', licenses / 'third_party', ignore=ignored)
        shutil.copy2(ROOT / 'requirements.txt', licenses / 'requirements.txt')
        launcher = destination / 'quickshare-linux'
        shutil.copy2(ROOT / 'README.md', destination / 'README.md')
        (destination / 'docs').mkdir()
        for doc in ('INTEROP-STATUS', 'BLE', 'BLUETOOTH-STREAM', 'HOTSPOT', 'WIFI-DIRECT'):
            shutil.copy2(ROOT / 'docs' / (doc + '.md'), destination / 'docs' / (doc + '.md'))
        shutil.copy2(ROOT / 'STATUS.md', destination / 'STATUS.md')
        launcher.write_text('#!/bin/sh\nset -eu\nROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)\nunset PYTHONHOME\nexport PYTHONPATH="$ROOT/app:$ROOT/vendor"\nexport PYTHONNOUSERSITE=1\nexec /usr/bin/python3 -P -B -m qsdesktop "$@"\n')
        launcher.chmod(0o755)
    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path, help='new bundle directory (must not already exist)')
    args = parser.parse_args()
    try:
        build(args.destination.absolute())
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f'Build failed: {exc}\n')


if __name__ == '__main__':
    main()
