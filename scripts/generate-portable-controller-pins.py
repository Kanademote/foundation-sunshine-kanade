"""Generate compile-only pins from an authenticated RustDesk Windows artifact."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import zipfile

REPO = 'Kanademote/rustdesk-kanade'
WORKFLOW = '.github/workflows/flutter-build.yml'
REQUIRED = {'rustdesk.exe', 'librustdesk.dll', 'flutter_windows.dll', 'data/app.so', 'data/icudtl.dat'}


def api(path):
    return json.loads(subprocess.check_output(['gh', 'api', f'repos/{REPO}/actions/{path}']))


def sha(file):
    return hashlib.file_digest(file, 'sha256').hexdigest()


def main(run_id, revision, digest, output):
    if not (re.fullmatch(r'[1-9][0-9]*', run_id) and re.fullmatch(r'[a-f0-9]{40}', revision)
            and re.fullmatch(r'[a-f0-9]{64}', digest)):
        raise ValueError('Invalid RustDesk run ID, revision, or digest')
    run = api(f'runs/{run_id}')
    if (run['path'].split('@', 1)[0], run['head_repository']['full_name'].lower(), run['head_sha'], run['conclusion']) != (WORKFLOW, REPO.lower(), revision, 'success'):
        raise ValueError('RustDesk run identity mismatch')
    artifact, = [a for a in api(f'runs/{run_id}/artifacts')['artifacts']
                 if a['name'] == f'rustdesk-windows-x64-{revision[:8]}']
    if artifact['expired'] or artifact['digest'] != f'sha256:{digest}':
        raise ValueError('RustDesk artifact identity mismatch')
    with tempfile.TemporaryFile() as download:
        subprocess.run(['gh', 'api', f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"], stdout=download, check=True)
        download.seek(0)
        if sha(download) != digest:
            raise ValueError('RustDesk artifact digest mismatch')
        download.seek(0)
        with zipfile.ZipFile(download) as package:
            pins = {}
            for item in package.infolist():
                if item.is_dir() or not item.filename.startswith('rustdesk/'):
                    continue
                name = item.filename.removeprefix('rustdesk/')
                relative = PurePosixPath(name)
                if relative.parts[0].casefold() in {'config', 'drivers', 'usbmmidd_v2', 'printer_driver_adapter.dll'}:
                    continue
                if (not re.fullmatch(r'[A-Za-z0-9_. /()-]+', name) or relative.is_absolute() or
                        name != relative.as_posix() or '..' in relative.parts or
                        any(part.endswith(('.', ' ')) for part in relative.parts) or
                        name.casefold() in pins):
                    raise ValueError(f'Invalid or duplicate RustDesk runtime member: {name}')
                with package.open(item) as member:
                    pins[name.casefold()] = (name, sha(member))
    if not REQUIRED <= pins.keys():
        raise ValueError(f'Missing required RustDesk runtime files: {REQUIRED - pins.keys()}')
    rows = '\n'.join(f'    {{"{name}", "{digest}"}},' for name, digest in sorted(pins.values()))
    Path(output).write_text('#pragma once\n#define KANADEMOTE_PORTABLE_PINS 1\n'
                           'static constexpr struct { const char* path; const char* sha256; } kKanademotePortablePins[] = {\n'
                           f'{rows}\n}};\n', encoding='ascii')


if __name__ == '__main__':
    main(*sys.argv[1:])
