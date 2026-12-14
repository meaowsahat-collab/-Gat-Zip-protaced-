"""
GAT Zip Protector - Flask web app.
Upload a project .zip, get back a protected .zip that runs the same
but ships no readable source - only an encrypted payload + loader.

Dev by Anas.
"""
import io
import os
import zipfile

from flask import Flask, render_template, request, send_file, flash, redirect, url_for

from protector import protect_zip, detect_entrypoint

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB
app.secret_key = os.environ.get("SECRET_KEY", "gat-zip-protector-dev-key")


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/protect")
def protect():
    f = request.files.get("project_zip")
    if not f or f.filename == "":
        flash("Please choose a .zip file to upload.", "error")
        return redirect(url_for("index"))

    if not f.filename.lower().endswith(".zip"):
        flash("Only .zip files are supported.", "error")
        return redirect(url_for("index"))

    entrypoint = (request.form.get("entrypoint") or "").strip() or None
    raw = f.read()

    try:
        zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        flash("That file isn't a valid zip archive.", "error")
        return redirect(url_for("index"))

    try:
        result = protect_zip(raw, entrypoint=entrypoint)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))

    base_name = os.path.splitext(os.path.basename(f.filename))[0]
    out_name = f"{base_name}-protected.zip"

    return send_file(
        io.BytesIO(result.zip_bytes),
        mimetype="application/zip",
        as_attachment=True,
        download_name=out_name,
    )


@app.post("/detect-entry")
def detect_entry():
    """AJAX helper: given an uploaded zip, return the auto-detected entrypoint (if any)."""
    f = request.files.get("project_zip")
    if not f:
        return {"entrypoint": None}
    try:
        with zipfile.ZipFile(io.BytesIO(f.read())) as zf:
            ep = detect_entrypoint(zf)
    except zipfile.BadZipFile:
        ep = None
    return {"entrypoint": ep}


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=bool(os.environ.get("DEBUG")))
