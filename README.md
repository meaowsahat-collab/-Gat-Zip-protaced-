# GAT Zip Protector 🔒

Upload a Termux / Python / shell project as a `.zip` and get back a **protected
package** that runs exactly the same, but no longer ships readable source
code — just an encrypted payload and a tiny loader.

> Dev by **Anas**

## How it works

1. You upload `project.zip`.
2. The server re-packs its contents and encrypts them (Fernet / AES) with a
   one-time key.
3. It returns a new zip containing only:
   - `run.sh` — entrypoint you run (`bash run.sh`)
   - `loader.py` — decrypts the payload into a temp folder at runtime, runs
     your original entry file, then deletes the temp folder
   - the encrypted blob (embedded inside `loader.py`)
4. Anyone who opens the protected zip in a file manager or Termux sees no
   source files — it only runs.

The original entry file (e.g. `run.sh`, `main.py`, `app.py`) is auto-detected,
or you can specify it manually in the form.

## Running locally

```bash
pip install -r requirements.txt
python app.py
# open http://localhost:5000
```

## Deploying

Ships with a `Procfile` (`gunicorn app:app`) — works out of the box on
Render, Railway, Fly.io, or any Python buildpack host.

## Releases

Every push to `main` automatically tags and publishes a new GitHub Release
via `.github/workflows/release.yml` — no manual steps needed.
