"""Threaded Tkinter GUI for Vault.

Tkinter is not thread-safe, so every widget is touched only by the main
thread. Each action runs in a daemon worker thread; the worker posts its
result or error to a ``queue.Queue`` and the main thread drains that queue
via ``after()``. That keeps the window responsive during the deliberately
expensive Argon2id key derivation and during folder packing/unpacking.
"""

from __future__ import annotations

import queue
import threading
import traceback
from pathlib import Path
from tkinter import Tk, StringVar, ttk, filedialog, messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText

import crypto
import fileops
from container import Vault

__all__ = ["VaultApp", "run"]

KDF_IDS = {"argon2": crypto.KDF_ARGON2ID, "scrypt": crypto.KDF_SCRYPT, "pbkdf2": crypto.KDF_PBKDF2}


class VaultApp:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.messages: queue.Queue[tuple[str, object]] = queue.Queue()
        self.busy = False
        self._build()
        self._poll()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build(self) -> None:
        self.root.title("Vault")
        self.root.geometry("740x580")
        self.root.minsize(660, 500)

        main = ttk.Frame(self.root, padding=12)
        main.grid(row=0, column=0, sticky="nsew")
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main.columnconfigure(1, weight=1)

        self.vault_var = self._tkvar()
        self.pw_var = self._tkvar()
        self.path_var = self._tkvar()
        self.mode_var = self._tkvar("Folder")
        self.kdf_var = self._tkvar("argon2")
        self.pad_var = self._tkvar("4096")

        # --- paths and options -------------------------------------------------
        row = 0
        ttk.Label(main, text="Vault file:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(main, textvariable=self.vault_var).grid(row=row, column=1, sticky="ew", pady=3)
        ttk.Button(main, text="Browse…", command=self._browse_vault).grid(row=row, column=2, padx=4)

        row += 1
        ttk.Label(main, text="Password:").grid(row=row, column=0, sticky="w", pady=3)
        self.pw_entry = ttk.Entry(main, textvariable=self.pw_var, show="*")
        self.pw_entry.grid(row=row, column=1, sticky="ew", pady=3)
        self.show_btn = ttk.Button(main, text="Show", command=self._toggle_password, width=8)
        self.show_btn.grid(row=row, column=2, padx=4)

        row += 1
        ttk.Label(main, text="Folder / file:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(main, textvariable=self.path_var).grid(row=row, column=1, sticky="ew", pady=3)
        ttk.Button(main, text="Browse…", command=self._browse_path).grid(row=row, column=2, padx=4)

        row += 1
        ttk.Label(main, text="Kind:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Combobox(
            main, textvariable=self.mode_var, values=("Folder", "File"), state="readonly", width=16
        ).grid(row=row, column=1, sticky="w", pady=3)
        ttk.Label(main, text="KDF:").grid(row=row, column=2, sticky="w", pady=3)
        ttk.Combobox(
            main,
            textvariable=self.kdf_var,
            values=tuple(KDF_IDS),
            state="readonly",
            width=12,
        ).grid(row=row, column=3, sticky="w", pady=3)
        ttk.Label(main, text="Pad block:").grid(row=row + 1, column=2, sticky="w", pady=3)
        ttk.Entry(main, textvariable=self.pad_var, width=12).grid(row=row + 1, column=3, sticky="w", pady=3)

        # --- actions -----------------------------------------------------------
        row += 2
        actions = ttk.Frame(main)
        actions.grid(row=row, column=0, columnspan=4, sticky="ew", pady=8)
        self.buttons = {}
        for i, (name, label, handler) in enumerate(
            (
                ("create", "Create", self._on_create),
                ("add", "Add password", self._on_add),
                ("unlock", "Unlock", self._on_unlock),
                ("change", "Change password", self._on_change),
                ("remove", "Remove", self._on_remove),
                ("info", "Info", self._on_info),
            )
        ):
            btn = ttk.Button(actions, text=label, command=handler)
            btn.grid(row=0, column=i, padx=2, sticky="ew")
            actions.columnconfigure(i, weight=1)
            self.buttons[name] = btn

        # --- progress / status --------------------------------------------------
        row += 1
        self.progress = ttk.Progressbar(main, mode="indeterminate")
        self.progress.grid(row=row, column=0, columnspan=3, sticky="ew", pady=4)
        self.status = ttk.Label(main, text="Ready", anchor="w")
        self.status.grid(row=row, column=3, sticky="ew", pady=4)

        # --- log ----------------------------------------------------------------
        row += 1
        ttk.Label(main, text="Log:").grid(row=row, column=0, sticky="nw", pady=(8, 2))
        self.log = ScrolledText(main, height=14, state="disabled", wrap="word")
        self.log.grid(row=row + 1, column=0, columnspan=4, sticky="nsew", pady=2)
        main.rowconfigure(row + 1, weight=1)
        ttk.Button(main, text="Clear log", command=self._clear_log).grid(
            row=row + 2, column=3, sticky="e", pady=4
        )

    @staticmethod
    def _tkvar(value: str = "") -> StringVar:
        return StringVar(value=value)

    # ------------------------------------------------------------------
    # UI helpers (main thread only)
    # ------------------------------------------------------------------
    def _toggle_password(self) -> None:
        showing = self.pw_entry.cget("show") == ""
        self.pw_entry.configure(show="" if showing else "*")
        self.show_btn.configure(text="Hide" if showing else "Show")

    def _browse_vault(self) -> None:
        chosen = filedialog.asksaveasfilename(
            title="Vault file", defaultextension=".vlt", filetypes=[("Vault", "*.vlt"), ("All", "*.*")]
        )
        if chosen:
            self.vault_var.set(chosen)

    def _browse_path(self) -> None:
        if self.mode_var.get() == "Folder":
            chosen = filedialog.askdirectory(title="Select folder")
        else:
            chosen = filedialog.asksaveasfilename(title="Select or name file")
        if chosen:
            self.path_var.set(chosen)

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def _append(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _set_busy(self, busy: bool, label: str = "") -> None:
        self.busy = busy
        for btn in self.buttons.values():
            btn.configure(state="disabled" if busy else "normal")
        if busy:
            self.progress.start(12)
            self.status.configure(text=label or "Working…")
        else:
            self.progress.stop()
            self.status.configure(text="Ready")

    # ------------------------------------------------------------------
    # background execution
    # ------------------------------------------------------------------
    def _start(self, worker, *args: object, label: str = "Working…") -> None:
        if self.busy:
            return
        self._set_busy(True, label)
        thread = threading.Thread(target=self._run_worker, args=(worker, args), daemon=True)
        thread.start()

    def _run_worker(self, worker, args: tuple[object, ...]) -> None:
        try:
            result = worker(*args)
            self.messages.put(("result", result))
        except Exception:  # noqa: BLE001 - surface any failure in the log
            self.messages.put(("error", traceback.format_exc()))
        finally:
            self.messages.put(("done", None))

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "result":
                    if payload is None:
                        self._append("No slot opens with that password.")
                    else:
                        self._append(str(payload))
                elif kind == "error":
                    self._append("ERROR:\n" + str(payload))
                    self.status.configure(text="Failed")
                elif kind == "done":
                    failed = self.status.cget("text") == "Failed"
                    self._set_busy(False)
                    if failed:
                        self.status.configure(text="Failed")
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    # ------------------------------------------------------------------
    # argument validation (main thread)
    # ------------------------------------------------------------------
    def _fields(self, need_path: bool = True, need_pw: bool = True) -> tuple[Path, str, Path] | None:
        vault = Path(self.vault_var.get().strip())
        password = self.pw_var.get()
        source = Path(self.path_var.get().strip())
        if not vault:
            messagebox.showwarning("Vault", "Choose a vault file first.")
            return None
        if need_pw and not password:
            messagebox.showwarning("Vault", "Enter a password.")
            return None
        if need_path and not self.path_var.get().strip():
            messagebox.showwarning("Vault", "Choose a folder or file.")
            return None
        return vault, password, source

    def _pad_block(self) -> int | None:
        try:
            pad = int(self.pad_var.get())
        except ValueError:
            messagebox.showwarning("Vault", "Pad block must be a number.")
            return None
        if not 256 <= pad <= 1 << 20 or pad & (pad - 1):
            messagebox.showwarning("Vault", "Pad block must be a power of two from 256 to 1048576.")
            return None
        return pad

    @staticmethod
    def _load_source(source: Path, vault: Path) -> bytes:
        exclude = []
        if source.is_dir():
            try:
                rel = vault.resolve().relative_to(source.resolve())
            except ValueError:
                pass
            else:
                exclude.append(rel.as_posix())
        return fileops.load_source(source, exclude=exclude)

    # ------------------------------------------------------------------
    # button handlers
    # ------------------------------------------------------------------
    def _on_create(self) -> None:
        fields = self._fields()
        pad = self._pad_block()
        if fields is None or pad is None:
            return
        vault, password, source = fields
        kdf_id = KDF_IDS[self.kdf_var.get()]
        self._start(self._work_create, vault, password, source, pad, kdf_id, label="Creating vault…")

    def _on_add(self) -> None:
        fields = self._fields()
        if fields is None:
            return
        vault, password, source = fields
        self._start(self._work_add, vault, password, source, label="Adding slot…")

    def _on_unlock(self) -> None:
        fields = self._fields(need_pw=False)
        if fields is None:
            return
        vault, _password, destination = fields
        password = self.pw_var.get()
        if not password:
            messagebox.showwarning("Vault", "Enter a password.")
            return
        self._start(self._work_unlock, vault, password, destination, label="Decrypting…")

    def _on_change(self) -> None:
        fields = self._fields(need_path=False)
        if fields is None:
            return
        vault, old, _ = fields
        new = simpledialog.askstring("Change password", "New password:", show="*")
        if not new:
            return
        self._start(self._work_change, vault, old, new, label="Re-keying slot…")

    def _on_remove(self) -> None:
        fields = self._fields(need_path=False)
        if fields is None:
            return
        vault, password, _ = fields
        if not messagebox.askyesno("Remove", "Permanently delete the slot opened by this password?"):
            return
        self._start(self._work_remove, vault, password, label="Removing slot…")

    def _on_info(self) -> None:
        fields = self._fields(need_path=False, need_pw=False)
        if fields is None:
            return
        self._start(self._work_info, fields[0], label="Reading metadata…")

    # ------------------------------------------------------------------
    # workers (never touch widgets)
    # ------------------------------------------------------------------
    @staticmethod
    def _work_create(vault: Path, password: str, source: Path, pad: int, kdf_id: int) -> str:
        value = VaultApp._load_source(source, vault)
        created = Vault.create(vault, password, value, pad_block=pad, kdf_id=kdf_id)
        return f"Created {vault} with {created.slot_count} slot."

    @staticmethod
    def _work_add(vault: Path, password: str, source: Path) -> str:
        container = Vault.load(vault)
        value = VaultApp._load_source(source, vault)
        container.add(password, value)
        container.save()
        return f"Added slot. {container.slot_count} slots total."

    @staticmethod
    def _work_unlock(vault: Path, password: str, destination: Path) -> str | None:
        container = Vault.load(vault)
        value = container.unlock(password)
        if value is None:
            return None
        return fileops.restore_value(value, destination)

    @staticmethod
    def _work_change(vault: Path, old: str, new: str) -> str:
        container = Vault.load(vault)
        container.change(old, new)
        container.save()
        return "Password changed. Other slots were untouched."

    @staticmethod
    def _work_remove(vault: Path, password: str) -> str:
        container = Vault.load(vault)
        container.remove(password)
        container.save()
        return f"Slot removed. {container.slot_count} slots remaining."

    @staticmethod
    def _work_info(vault: Path) -> str:
        container = Vault.load(vault)
        p = container.params
        return (
            f"path:       {vault}\n"
            f"size:       {vault.stat().st_size} bytes\n"
            f"slots:      {container.slot_count}\n"
            f"pad block:  {container.pad_block} bytes\n"
            f"kdf id:     {p.kdf_id}\n"
            f"kdf params: mem={p.mem} time={p.time} lanes={p.parallel}"
        )


def run() -> None:
    root = Tk()
    VaultApp(root)
    root.mainloop()


if __name__ == "__main__":
    run()
