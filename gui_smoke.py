import tempfile
import time
from pathlib import Path
from tkinter import Tk

import gui


def pump(root, app, limit=400):
    for _ in range(limit):
        root.update()
        if not app.busy:
            return
        time.sleep(0.02)
    raise AssertionError("worker did not finish")


with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    src = base / "src"
    src.mkdir()
    (src / "a.txt").write_text("gui payload", encoding="utf-8")
    vault = base / "v.vlt"

    root = Tk()
    app = gui.VaultApp(root)
    app.kdf_var.set("scrypt")

    app.vault_var.set(str(vault))
    app.pw_var.set("one")
    app.path_var.set(str(src))
    app._on_create()
    pump(root, app)
    assert "Created" in app.log.get("1.0", "end"), app.log.get("1.0", "end")
    assert vault.exists()

    # add a second password from a raw file
    raw = base / "raw.bin"
    raw.write_bytes(b"raw bytes")
    app.pw_var.set("two")
    app.path_var.set(str(raw))
    app._on_add()
    pump(root, app)
    assert "Added slot" in app.log.get("1.0", "end")

    # unlock the folder value in a background thread
    app.pw_var.set("one")
    app.path_var.set(str(base / "out"))
    app._on_unlock()
    pump(root, app)
    assert (base / "out" / "a.txt").read_text(encoding="utf-8") == "gui payload"

    # wrong password should not create anything
    app.pw_var.set("wrong")
    app.path_var.set(str(base / "nope"))
    app._on_unlock()
    pump(root, app)
    assert "No slot opens" in app.log.get("1.0", "end")

    root.destroy()
    print("GUI threaded smoke test OK")
