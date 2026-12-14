# GAT Zip Protector 🔒

An Android app (and a small web app) that takes a Termux / Python / shell
project `.zip` and gives back a **protected package** that runs exactly the
same — but ships no readable source code, only an encrypted blob and a tiny
loader.

> Dev by **Anas**

## Android app (main)

Everything runs **on-device, fully offline** — no server, no internet needed:

1. Pick your `project.zip` in the app.
2. It's **AES-256-GCM encrypted** with a one-time key, entirely in the app
   (Web Crypto API).
3. You get back a new zip containing only:
   - `run.sh` — entrypoint (`bash run.sh`)
   - `loader.py` — decrypts the payload into a temp folder at runtime, runs
     your original entry file, then deletes the temp folder
   - the encrypted blob (embedded inside `loader.py`)
4. Share/save the protected zip from the share sheet.

The original entry file (e.g. `run.sh`, `main.py`, `app.py`) is auto-detected,
or you can type it in manually.

### Building the APK yourself

```bash
npm ci
npx cap sync android
cd android
./gradlew assembleDebug
# APK at android/app/build/outputs/apk/debug/app-debug.apk
```

### Releases

Every push to `main` automatically builds the APK and publishes it as a
GitHub Release via `.github/workflows/release.yml` — no manual steps.

## Web app (optional / legacy)

The original Flask version (`app.py`, same protection logic server-side) is
still in the repo in case you want a browser-based version too:

```bash
pip install -r requirements.txt
python app.py
```
