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
    "if ! python3 -c 'import cryptography' 2>/dev/null; then\n" +
    "  pip install --quiet --disable-pip-version-check cryptography \\\n" +
    "    || pip install --quiet --break-system-packages cryptography\n" +
    "fi\n" +
    'exec python3 loader.py "$@"\n'
  );
}

function renderLoaderPy(keyB64, ivB64, payloadB64, entrypoint) {
  return (
    '"""\n' +
    "Auto-generated loader. Do not edit.\n" +
    "Protected with GAT Zip Protector - dev by Anas.\n" +
    '"""\n' +
    "import atexit\n" +
    "import base64\n" +
    "import io\n" +
    "import os\n" +
    "import shutil\n" +
    "import subprocess\n" +
    "import sys\n" +
    "import tempfile\n" +
    "import zipfile\n" +
    "\n" +
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n" +
    "\n" +
    `_KEY = base64.b64decode(${JSON.stringify(keyB64)})\n` +
    `_IV = base64.b64decode(${JSON.stringify(ivB64)})\n` +
    `_PAYLOAD = base64.b64decode(${JSON.stringify(payloadB64)})\n` +
    `_ENTRYPOINT = ${JSON.stringify(entrypoint)}\n` +
    "\n" +
    "\n" +
    "def _main():\n" +
    "    data = AESGCM(_KEY).decrypt(_IV, _PAYLOAD, None)\n" +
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
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, buf)
  );
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));

  const keyB64 = b64encode(rawKey);
  const ivB64 = b64encode(iv);
  const payloadB64 = b64encode(ciphertext);

  onStatus("Packaging protected zip…");
  const out = new JSZip();
  out.file("loader.py", renderLoaderPy(keyB64, ivB64, payloadB64, entrypoint));
  out.file("run.sh", renderRunSh());
  out.file(
    "README.txt",
    "This package is protected by GAT Zip Protector.\n" +
      "To run it: bash run.sh\n" +
      "(Requires python3; 'cryptography' is auto-installed if missing.)\n" +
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
