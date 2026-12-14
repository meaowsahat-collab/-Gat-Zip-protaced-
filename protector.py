"""
GAT Zip Protector - core packaging logic.

Takes an uploaded project .zip and produces a new, protected .zip that:
  - runs exactly the same way (same entrypoint)
  - does NOT contain the original, readable source files
  - instead ships a single encrypted blob + a tiny loader that decrypts
    the project into a throwaway temp folder at run time and executes it.

Deliberately uses only the Python standard library (hashlib/hmac) for the
encryption, with no third-party crypto package (no `cryptography`, no
`pycryptodome`). That keeps the generated `loader.py` runnable anywhere,
including restricted Python runtimes (e.g. Chaquopy-based Android apps)
that can't load native libs like libffi.

Dev by Anas.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import zipfile
from dataclasses import dataclass

# Common entrypoint filenames we try to auto-detect, in priority order.
AUTO_ENTRYPOINTS = [
    "run.sh", "start.sh", "install.sh", "setup.sh",
    "main.py", "app.py", "start.py", "run.py", "index.py",
]


@dataclass
class ProtectResult:
    zip_bytes: bytes
    entrypoint: str
    file_count: int


def _zip_to_bytes(src_zip: zipfile.ZipFile) -> bytes:
    """Re-pack an open source zip's contents into a fresh, deterministic zip blob."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
        for info in src_zip.infolist():
            if info.is_dir():
                continue
            data = src_zip.read(info.filename)
            out.writestr(info.filename, data)
    return buf.getvalue()


def detect_entrypoint(src_zip: zipfile.ZipFile) -> str | None:
    names = {n.split("/")[-1]: n for n in src_zip.namelist() if not n.endswith("/")}
    top_level = [n for n in src_zip.namelist() if not n.endswith("/") and "/" not in n]
    search_pool = top_level if top_level else list(names.values())

    for candidate in AUTO_ENTRYPOINTS:
        for n in search_pool:
            if n.split("/")[-1] == candidate:
                return n
    return None


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """HMAC-SHA256 counter-mode keystream - pure stdlib, no cipher library needed."""
    out = bytearray()
    i = 0
    while len(out) < length:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:length])


def _encrypt(payload: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (key, nonce, ciphertext, mac). Encrypt-then-MAC with HMAC-SHA256."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    ks = _keystream(key, nonce, len(payload))
    ciphertext = bytes(a ^ b for a, b in zip(payload, ks))
    mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return key, nonce, ciphertext, mac


def protect_zip(file_bytes: bytes, entrypoint: str | None = None) -> ProtectResult:
    """
    file_bytes: raw bytes of the uploaded (unprotected) project zip.
    entrypoint: path *inside* the zip to run (e.g. "run.sh" or "main.py").
                If None, we try to auto-detect it.

    Returns a ProtectResult with the new protected zip's bytes.
    """
    with zipfile.ZipFile(io.BytesIO(file_bytes)) as src:
        names = [n for n in src.namelist() if not n.endswith("/")]
        if not names:
            raise ValueError("The uploaded zip is empty.")

        if not entrypoint:
            entrypoint = detect_entrypoint(src)
        if not entrypoint or entrypoint not in src.namelist():
            raise ValueError(
                "Could not detect an entrypoint automatically. "
                "Please specify the file to run (e.g. run.sh or main.py)."
            )

        payload = _zip_to_bytes(src)
        file_count = len(names)

    key, nonce, ciphertext, mac = _encrypt(payload)

    key_b64 = base64.b64encode(key).decode()
    nonce_b64 = base64.b64encode(nonce).decode()
    ciphertext_b64 = base64.b64encode(ciphertext).decode()
    mac_b64 = base64.b64encode(mac).decode()

    loader_py = _render_loader(key_b64, nonce_b64, ciphertext_b64, mac_b64, entrypoint)
    run_sh = _render_run_sh()

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as out:
        out.writestr("loader.py", loader_py)
        out.writestr("run.sh", run_sh)
        out.writestr(
            "README.txt",
            "This package is protected by GAT Zip Protector.\n"
            "To run it: bash run.sh (or run loader.py with python3).\n"
            "No extra packages needed - pure Python standard library only.\n"
            "Dev by Anas.\n",
        )

    return ProtectResult(zip_bytes=out_buf.getvalue(), entrypoint=entrypoint, file_count=file_count)


def _render_run_sh() -> str:
    return (
        "#!/usr/bin/env bash\n"
        "set -e\n"
        "DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n"
        "cd \"$DIR\"\n"
        "exec python3 loader.py \"$@\"\n"
    )


def _render_loader(key_b64: str, nonce_b64: str, ciphertext_b64: str, mac_b64: str, entrypoint: str) -> str:
    return f'''"""
Auto-generated loader. Do not edit.
Protected with GAT Zip Protector - dev by Anas.
Uses only the Python standard library (hashlib/hmac) - no third-party
crypto package needed, so this also runs inside restricted Python
runtimes (e.g. Chaquopy-based apps) that can't load native libffi.
"""
import atexit
import base64
import hashlib
import hmac
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

_KEY = base64.b64decode({key_b64!r})
_NONCE = base64.b64decode({nonce_b64!r})
_CIPHERTEXT = base64.b64decode({ciphertext_b64!r})
_MAC = base64.b64decode({mac_b64!r})
_ENTRYPOINT = {entrypoint!r}


def _keystream(key, nonce, length):
    out = bytearray()
    i = 0
    while len(out) < length:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:length])


def _decrypt(key, nonce, ciphertext, mac):
    expected = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("Integrity check failed - file is corrupted or was tampered with.")
    ks = _keystream(key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, ks))


def _main():
    data = _decrypt(_KEY, _NONCE, _CIPHERTEXT, _MAC)
    workdir = tempfile.mkdtemp(prefix="gatzip_")
    atexit.register(lambda: shutil.rmtree(workdir, ignore_errors=True))

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        zf.extractall(workdir)

    target = os.path.join(workdir, _ENTRYPOINT)
    extra_args = sys.argv[1:]

    if _ENTRYPOINT.endswith(".py"):
        cmd = [sys.executable, target, *extra_args]
    elif _ENTRYPOINT.endswith(".sh"):
        cmd = ["bash", target, *extra_args]
    else:
        cmd = [target, *extra_args]

    proc = subprocess.run(cmd, cwd=workdir)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(_main())
'''
