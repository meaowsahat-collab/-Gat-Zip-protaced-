/*
 * GAT Zip Protector - on-device logic.
 * Runs fully offline inside the Android app: no server, no internet needed.
 * Dev by Anas.
 */

const AUTO_ENTRYPOINTS = [
  "run.sh", "start.sh", "install.sh", "setup.sh",
  "main.py", "app.py", "start.py", "run.py", "index.py",
];

function b64encode(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

async function hmacImportKey(keyBytes) {
  return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
}

/**
 * Keyed pseudorandom XOR stream cipher (HMAC-SHA256 counter mode), plus a
 * separate HMAC tag for integrity (encrypt-then-MAC). Deliberately avoids
 * AES/cryptography packages entirely: this only needs HMAC-SHA256, which is
 * available via Web Crypto here and via Python's stdlib `hmac`/`hashlib` on
 * the decrypting side - no native libs, so it also works inside restricted
 * Python runtimes (e.g. Chaquopy-based apps) that can't load libffi.
 */
async function hmacStreamXor(keyBytes, nonceBytes, data) {
  const cryptoKey = await hmacImportKey(keyBytes);
  const blockSize = 32; // SHA-256 output size
  const numBlocks = Math.ceil(data.length / blockSize);
  const out = new Uint8Array(data.length);
  for (let i = 0; i < numBlocks; i++) {
    const counter = new DataView(new ArrayBuffer(8));
    counter.setBigUint64(0, BigInt(i), false); // big-endian, matches Python's i.to_bytes(8, "big")
    const input = new Uint8Array(nonceBytes.length + 8);
    input.set(nonceBytes, 0);
    input.set(new Uint8Array(counter.buffer), nonceBytes.length);
    const block = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, input));
    const start = i * blockSize;
    const end = Math.min(start + blockSize, data.length);
    for (let j = start; j < end; j++) out[j] = data[j] ^ block[j - start];
  }
  return out;
}

async function hmacTag(keyBytes, data) {
  const cryptoKey = await hmacImportKey(keyBytes);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

async function detectEntrypoint(zip) {
  const names = Object.keys(zip.files).filter((n) => !zip.files[n].dir);
  const topLevel = names.filter((n) => !n.includes("/"));
  const pool = topLevel.length ? topLevel : names;
  for (const candidate of AUTO_ENTRYPOINTS) {
    const hit = pool.find((n) => n.split("/").pop() === candidate);
    if (hit) return hit;
  }
  return null;
}

function renderRunSh() {
  return (
    "#!/usr/bin/env bash\n" +
    "set -e\n" +
    'DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n' +
    'cd "$DIR"\n' +
    'exec python3 loader.py "$@"\n'
  );
}

function renderLoaderPy(keyB64, nonceB64, ciphertextB64, macB64, entrypoint) {
  return (
    '"""\n' +
    "Auto-generated loader. Do not edit.\n" +
    "Protected with GAT Zip Protector - dev by Anas.\n" +
    "Uses only the Python standard library (hashlib/hmac) - no third-party\n" +
    "crypto package needed, so this also runs inside restricted Python\n" +
    "runtimes (e.g. Chaquopy-based apps) that can't load native libffi.\n" +
    '"""\n' +
    "import atexit\n" +
    "import base64\n" +
    "import hashlib\n" +
    "import hmac\n" +
    "import io\n" +
    "import os\n" +
    "import shutil\n" +
    "import subprocess\n" +
    "import sys\n" +
    "import tempfile\n" +
    "import zipfile\n" +
    "\n" +
    `_KEY = base64.b64decode(${JSON.stringify(keyB64)})\n` +
    `_NONCE = base64.b64decode(${JSON.stringify(nonceB64)})\n` +
    `_CIPHERTEXT = base64.b64decode(${JSON.stringify(ciphertextB64)})\n` +
    `_MAC = base64.b64decode(${JSON.stringify(macB64)})\n` +
    `_ENTRYPOINT = ${JSON.stringify(entrypoint)}\n` +
    "\n" +
    "\n" +
    "def _keystream(key, nonce, length):\n" +
    "    out = bytearray()\n" +
    "    i = 0\n" +
    "    while len(out) < length:\n" +
    '        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()\n' +
    "        i += 1\n" +
    "    return bytes(out[:length])\n" +
    "\n" +
    "\n" +
    "def _decrypt(key, nonce, ciphertext, mac):\n" +
    "    expected = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()\n" +
    "    if not hmac.compare_digest(expected, mac):\n" +
    '        raise ValueError("Integrity check failed - file is corrupted or was tampered with.")\n' +
    "    ks = _keystream(key, nonce, len(ciphertext))\n" +
    "    return bytes(a ^ b for a, b in zip(ciphertext, ks))\n" +
    "\n" +
    "\n" +
    "def _main():\n" +
    "    data = _decrypt(_KEY, _NONCE, _CIPHERTEXT, _MAC)\n" +
    '    workdir = tempfile.mkdtemp(prefix="gatzip_")\n' +
    "    atexit.register(lambda: shutil.rmtree(workdir, ignore_errors=True))\n" +
    "\n" +
    "    with zipfile.ZipFile(io.BytesIO(data)) as zf:\n" +
    "        zf.extractall(workdir)\n" +
    "\n" +
    "    target = os.path.join(workdir, _ENTRYPOINT)\n" +
    "    extra_args = sys.argv[1:]\n" +
    "\n" +
    '    if _ENTRYPOINT.endswith(".py"):\n' +
    "        cmd = [sys.executable, target, *extra_args]\n" +
    '    elif _ENTRYPOINT.endswith(".sh"):\n' +
    '        cmd = ["bash", target, *extra_args]\n' +
    "    else:\n" +
    "        cmd = [target, *extra_args]\n" +
    "\n" +
    "    proc = subprocess.run(cmd, cwd=workdir)\n" +
    "    return proc.returncode\n" +
    "\n" +
    "\n" +
    'if __name__ == "__main__":\n' +
    "    sys.exit(_main())\n"
  );
}

async function protectProject(file, manualEntrypoint, onStatus) {
  onStatus("Reading zip…");
  const buf = new Uint8Array(await file.arrayBuffer());

  const zip = await JSZip.loadAsync(buf);
  const names = Object.keys(zip.files).filter((n) => !zip.files[n].dir);
  if (!names.length) throw new Error("The uploaded zip is empty.");

  let entrypoint = manualEntrypoint;
  if (!entrypoint) {
    entrypoint = await detectEntrypoint(zip);
  }
  if (!entrypoint || !(entrypoint in zip.files)) {
    throw new Error(
      "Could not detect an entrypoint automatically. Please specify the file to run (e.g. run.sh or main.py)."
    );
  }

  onStatus("Encrypting project…");
  const key = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const ciphertext = await hmacStreamXor(key, nonce, buf);
  const macInput = new Uint8Array(nonce.length + ciphertext.length);
  macInput.set(nonce, 0);
  macInput.set(ciphertext, nonce.length);
  const mac = await hmacTag(key, macInput);

  const keyB64 = b64encode(key);
  const nonceB64 = b64encode(nonce);
  const ciphertextB64 = b64encode(ciphertext);
  const macB64 = b64encode(mac);

  onStatus("Packaging protected zip…");
  const out = new JSZip();
  out.file("loader.py", renderLoaderPy(keyB64, nonceB64, ciphertextB64, macB64, entrypoint));
  out.file("run.sh", renderRunSh());
  out.file(
    "README.txt",
    "This package is protected by GAT Zip Protector.\n" +
      "To run it: bash run.sh (or run loader.py with python3).\n" +
      "No extra packages needed - pure Python standard library only.\n" +
      "Dev by Anas.\n"
  );

  const outBytes = await out.generateAsync({ type: "uint8array" });
  return { bytes: outBytes, entrypoint, fileCount: names.length };
}

async function saveAndShare(bytes, filename) {
  const b64 = b64encode(bytes);
  const { Filesystem, Share } = (window.Capacitor && window.Capacitor.Plugins) || {};

  if (Filesystem) {
    const written = await Filesystem.writeFile({
      path: filename,
      data: b64,
      directory: "CACHE",
      recursive: true,
    });
    if (Share) {
      await Share.share({
        title: "GAT Zip Protector",
        text: "Here is your protected zip.",
        url: written.uri,
      });
      return { mode: "shared" };
    }
    return { mode: "saved", uri: written.uri };
  }

  // Fallback for plain-browser testing (no Capacitor bridge).
  const blob = new Blob([bytes], { type: "application/zip" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
  return { mode: "downloaded" };
}
