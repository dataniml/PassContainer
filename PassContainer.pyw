"""
PassContainer v2.0
Container-based password vault (coding exercise) with:
- Argon2id key derivation + AES-256-GCM authenticated encryption
- Fixed-bucket random padding (eliminates file-size side channel)
- Batch fake/decoy container generator
"""

from __future__ import annotations

import json
import os
import secrets
import string
import struct
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

# Verify modern cryptography dependency with a GUI dialog (visible even in .pyw)
try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    _err_root = tk.Tk()
    _err_root.withdraw()
    messagebox.showerror(
        "Missing Library",
        "PassContainer v2.0 requires the cryptography library (v44.0.0+).\n\n"
        "Install or upgrade using:\n"
        "pip install --upgrade cryptography",
    )
    _err_root.destroy()
    raise SystemExit(1)


# =============================================================================
# Container format & cryptography
# =============================================================================

APP_TITLE = "PassContainer v2.0"
FILE_EXTENSION = ".pcv"
FILE_TYPES = [("PassContainer Vault", "*.pcv"), ("All files", "*.*")]

# Binary header (43 bytes, big-endian, no alignment padding):
#   magic (4B) | version (1B) | iterations (4B) | lanes (2B) |
#   memory_cost_KiB (4B) | salt (16B) | nonce (12B)
HEADER_STRUCT = struct.Struct(">4sBIHI16s12s")
MAGIC = b"PCV2"
FORMAT_VERSION = 2

# RFC 9106 balanced parameters for interactive desktop use (~64 MiB RAM)
DEFAULT_KDF_ITERATIONS = 3
DEFAULT_KDF_LANES = 4
DEFAULT_KDF_MEMORY_COST = 65536  # KiB (64 MiB)

# Safety bounds when reading untrusted files
MAX_KDF_ITERATIONS = 20
MAX_KDF_LANES = 16
MIN_KDF_MEMORY_COST = 8192       # 8 MiB
MAX_KDF_MEMORY_COST = 1048576    # 1 GiB

# Default padded plaintext bucket size (total file size = 43 + 8192 + 16 = 8251 B)
DEFAULT_BLOCK_SIZE = 8192
BLOCK_SIZE_OPTIONS = [8192, 16384, 32768, 65536]

CLIPBOARD_CLEAR_SECONDS = 20
DEFAULT_ROW_COUNT = 8


def derive_key(
    password: str,
    salt: bytes,
    extra_code: str = "",
    iterations: int = DEFAULT_KDF_ITERATIONS,
    lanes: int = DEFAULT_KDF_LANES,
    memory_cost: int = DEFAULT_KDF_MEMORY_COST,
) -> bytes:
    """Derive a 256-bit AES key using Argon2id."""
    secret_bytes = extra_code.encode("utf-8") if extra_code else None
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
        secret=secret_bytes,
    )
    return kdf.derive(password.encode("utf-8"))


def pad_payload(data: bytes, block_size: int = DEFAULT_BLOCK_SIZE) -> bytes:
    """Prefix payload with 4-byte length and pad with CSPRNG bytes to block boundary."""
    needed = 4 + len(data)
    target_size = max(block_size, ((needed + block_size - 1) // block_size) * block_size)
    pad_len = target_size - needed
    return struct.pack(">I", len(data)) + data + secrets.token_bytes(pad_len)


def unpad_payload(padded: bytes) -> bytes:
    """Extract original JSON bytes from a length-prefixed padded payload."""
    if len(padded) < 4:
        raise ValueError("Payload is too short.")
    (data_len,) = struct.unpack(">I", padded[:4])
    if 4 + data_len > len(padded):
        raise ValueError("Payload length field is invalid.")
    return padded[4 : 4 + data_len]


def pack_container(
    entries: list[dict[str, str]],
    notes: str,
    password: str,
    extra_code: str = "",
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> bytes:
    """Serialize, pad, and encrypt a real vault container."""
    raw_json = json.dumps(
        {"entries": entries, "notes": notes},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    padded = pad_payload(raw_json, block_size=block_size)

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_LANES,
        DEFAULT_KDF_MEMORY_COST,
        salt,
        nonce,
    )

    key = derive_key(
        password=password,
        salt=salt,
        extra_code=extra_code,
        iterations=DEFAULT_KDF_ITERATIONS,
        lanes=DEFAULT_KDF_LANES,
        memory_cost=DEFAULT_KDF_MEMORY_COST,
    )
    ciphertext = AESGCM(key).encrypt(nonce, padded, header)
    return header + ciphertext


def unpack_container(
    blob: bytes,
    password: str,
    extra_code: str = "",
) -> tuple[list[dict[str, str]], str, int]:
    """Validate header, derive key, authenticate, and decrypt a vault container."""
    min_size = HEADER_STRUCT.size + 4 + 16  # header + length prefix + GCM tag
    if len(blob) < min_size:
        raise ValueError("The file is not a valid PassContainer vault.")

    header = blob[: HEADER_STRUCT.size]
    ciphertext = blob[HEADER_STRUCT.size :]

    magic, version, iterations, lanes, memory_cost, salt, nonce = HEADER_STRUCT.unpack(
        header
    )
    if magic != MAGIC or version != FORMAT_VERSION:
        raise ValueError("Unknown file format or version.")

    if not (
        1 <= iterations <= MAX_KDF_ITERATIONS
        and 1 <= lanes <= MAX_KDF_LANES
        and MIN_KDF_MEMORY_COST <= memory_cost <= MAX_KDF_MEMORY_COST
    ):
        raise ValueError("Container KDF parameters are outside the allowed bounds.")

    key = derive_key(
        password=password,
        salt=salt,
        extra_code=extra_code,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    )

    try:
        padded = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise PermissionError(
            "Wrong master password / extra code, or the file is corrupted."
        ) from exc

    raw_json = unpad_payload(padded)
    data: dict[str, Any] = json.loads(raw_json.decode("utf-8"))

    raw_entries = data.get("entries", [])
    entries: list[dict[str, str]] = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            if isinstance(item, dict):
                entries.append(
                    {
                        "site": str(item.get("site", "")),
                        "username": str(item.get("username", "")),
                        "password": str(item.get("password", "")),
                    }
                )

    notes = str(data.get("notes", ""))
    return entries, notes, len(padded)


# =============================================================================
# Decoy / fake container generation
# =============================================================================

_FAKE_SITES = [
    "mail.example.net",
    "cloud.storage.io",
    "git.workplace.org",
    "bank.nordic.example",
    "forum.tech.fi",
    "shop.hardware.eu",
    "vpn.gateway.net",
    "notes.personal.org",
    "server-01.internal",
    "media.stream.example",
    "backup.nas.local",
    "portal.service.fi",
]

_FAKE_USER_PREFIXES = [
    "admin",
    "user",
    "dev",
    "ops",
    "mail",
    "m.korhonen",
    "j.virtanen",
    "k.nieminen",
    "account",
    "backup",
]


def _random_string(length: int, alphabet: str) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def build_fake_container(block_size: int = DEFAULT_BLOCK_SIZE) -> bytes:
    """
    Create a fake container that is byte-for-byte indistinguishable in format,
    header structure, entropy, and total file size from a real container.

    Uses a uniformly random 256-bit key directly instead of running Argon2id on
    a throwaway password: computationally indistinguishable from a KDF-derived
    key while allowing hundreds of decoys to be generated almost instantly.
    """
    pw_alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+?"
    entry_count = secrets.randbelow(8) + 3  # 3..10 plausible rows
    fake_entries: list[dict[str, str]] = []
    for _ in range(entry_count):
        site = secrets.choice(_FAKE_SITES)
        user = f"{secrets.choice(_FAKE_USER_PREFIXES)}{secrets.randbelow(999)}"
        passwd = _random_string(secrets.randbelow(13) + 12, pw_alphabet)
        fake_entries.append({"site": site, "username": user, "password": passwd})

    note_lines = [
        _random_string(secrets.randbelow(40) + 10, string.ascii_letters + string.digits + " ")
        for _ in range(secrets.randbelow(5))
    ]
    fake_notes = "\n".join(note_lines)

    raw_json = json.dumps(
        {"entries": fake_entries, "notes": fake_notes},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    # Ensure fake payload never overflows the chosen target block size
    max_json_len = block_size - 4
    if len(raw_json) > max_json_len:
        raw_json = json.dumps(
            {"entries": fake_entries[:3], "notes": ""},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

    padded = pad_payload(raw_json, block_size=block_size)

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION,
        DEFAULT_KDF_ITERATIONS,
        DEFAULT_KDF_LANES,
        DEFAULT_KDF_MEMORY_COST,
        salt,
        nonce,
    )

    throwaway_key = secrets.token_bytes(32)
    ciphertext = AESGCM(throwaway_key).encrypt(nonce, padded, header)
    return header + ciphertext


def atomic_write_bytes(target_path: Path, data: bytes) -> None:
    """Write file atomically via temporary sibling file to prevent corruption."""
    tmp_path = target_path.with_name(
        f".{target_path.name}.{secrets.token_hex(6)}.tmp"
    )
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


# =============================================================================
# Modal dialogs
# =============================================================================

class CredentialsDialog(tk.Toplevel):
    """Modal dialog for master password (+ optional extra code)."""

    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        prompt: str,
        confirm: bool = False,
    ) -> None:
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: tuple[str, str] | None = None
        self._confirm = confirm
        self._show_var = tk.BooleanVar(value=False)

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text=prompt, wraplength=340).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10)
        )

        ttk.Label(frame, text="Master password:").grid(row=1, column=0, sticky="w", pady=4)
        self._pw_entry = ttk.Entry(frame, width=32, show="*")
        self._pw_entry.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=4)

        row_idx = 2
        self._confirm_entry: ttk.Entry | None = None
        if confirm:
            ttk.Label(frame, text="Confirm password:").grid(
                row=row_idx, column=0, sticky="w", pady=4
            )
            self._confirm_entry = ttk.Entry(frame, width=32, show="*")
            self._confirm_entry.grid(
                row=row_idx, column=1, sticky="ew", padx=(8, 0), pady=4
            )
            row_idx += 1

        ttk.Label(frame, text="Extra code (optional):").grid(
            row=row_idx, column=0, sticky="w", pady=4
        )
        self._code_entry = ttk.Entry(frame, width=32, show="*")
        self._code_entry.grid(
            row=row_idx, column=1, sticky="ew", padx=(8, 0), pady=4
        )
        row_idx += 1

        ttk.Checkbutton(
            frame,
            text="Show inputs",
            variable=self._show_var,
            command=self._toggle_visibility,
        ).grid(row=row_idx, column=1, sticky="w", padx=(8, 0), pady=(4, 10))
        row_idx += 1

        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=row_idx, column=0, columnspan=2, sticky="e")
        ttk.Button(btn_frame, text="Cancel", command=self._on_cancel).pack(
            side="right", padx=(6, 0)
        )
        ttk.Button(btn_frame, text="OK", command=self._on_ok).pack(side="right")

        self.bind("<Return>", lambda _e: self._on_ok())
        self.bind("<Escape>", lambda _e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        self._pw_entry.focus_set()
        self._center_over_parent(parent)

    def _center_over_parent(self, parent: tk.Misc) -> None:
        self.update_idletasks()
        px = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(0, px)}+{max(0, py)}")

    def _toggle_visibility(self) -> None:
        char = "" if self._show_var.get() else "*"
        self._pw_entry.config(show=char)
        self._code_entry.config(show=char)
        if self._confirm_entry is not None:
            self._confirm_entry.config(show=char)

    def _on_ok(self) -> None:
        password = self._pw_entry.get()
        extra_code = self._code_entry.get()

        if self._confirm:
            if len(password) < 8:
                messagebox.showwarning(
                    "Password Too Short",
                    "The master password must be at least 8 characters long.",
                    parent=self,
                )
                return
            assert self._confirm_entry is not None
            if password != self._confirm_entry.get():
                messagebox.showwarning(
                    "Passwords Do Not Match",
                    "The entered master passwords do not match.",
                    parent=self,
                )
                return
        elif not password:
            messagebox.showwarning(
                "Missing Password",
                "Please enter the master password.",
                parent=self,
            )
            return

        self.result = (password, extra_code)
        self.destroy()

    def _on_cancel(self) -> None:
        self.result = None
        self.destroy()


class FakeContainerDialog(tk.Toplevel):
    """Modal dialog for generating X decoy containers into a directory."""

    def __init__(self, parent: tk.Misc, default_block_size: int = DEFAULT_BLOCK_SIZE) -> None:
        super().__init__(parent)
        self.title("Generate Fake Password Containers")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self._dir_var = tk.StringVar(value=str(Path.home()))
        self._count_var = tk.IntVar(value=25)
        self._mode_var = tk.StringVar(value="sequential")
        self._prefix_var = tk.StringVar(value="vault_")
        self._ext_var = tk.StringVar(value=FILE_EXTENSION)
        self._size_var = tk.StringVar(value=self._format_size_label(default_block_size))
        self._jitter_var = tk.BooleanVar(value=True)
        self._days_var = tk.IntVar(value=180)

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)

        # Target directory
        ttk.Label(frame, text="Target folder:").grid(row=0, column=0, sticky="w", pady=4)
        dir_row = ttk.Frame(frame)
        dir_row.grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=4)
        ttk.Entry(dir_row, textvariable=self._dir_var, width=32).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(dir_row, text="Browse...", command=self._browse_dir).pack(
            side="left", padx=(6, 0)
        )

        # Count
        ttk.Label(frame, text="Number of fake containers (1–1000):").grid(
            row=1, column=0, sticky="w", pady=4
        )
        ttk.Spinbox(
            frame, from_=1, to=1000, textvariable=self._count_var, width=10
        ).grid(row=1, column=1, sticky="w", padx=(8, 0), pady=4)

        # Naming mode
        ttk.Label(frame, text="Naming style:").grid(row=2, column=0, sticky="w", pady=4)
        mode_frame = ttk.Frame(frame)
        mode_frame.grid(row=2, column=1, sticky="w", padx=(8, 0), pady=4)
        ttk.Radiobutton(
            mode_frame,
            text="Prefix + number",
            variable=self._mode_var,
            value="sequential",
            command=self._update_prefix_state,
        ).pack(side="left")
        ttk.Radiobutton(
            mode_frame,
            text="Random name",
            variable=self._mode_var,
            value="random",
            command=self._update_prefix_state,
        ).pack(side="left", padx=(10, 0))

        # Prefix
        ttk.Label(frame, text="Prefix:").grid(row=3, column=0, sticky="w", pady=4)
        self._prefix_entry = ttk.Entry(frame, textvariable=self._prefix_var, width=20)
        self._prefix_entry.grid(row=3, column=1, sticky="w", padx=(8, 0), pady=4)

        # Extension
        ttk.Label(frame, text="File extension:").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Entry(frame, textvariable=self._ext_var, width=12).grid(
            row=4, column=1, sticky="w", padx=(8, 0), pady=4
        )

        # Target size bucket
        ttk.Label(frame, text="Container size bucket:").grid(
            row=5, column=0, sticky="w", pady=4
        )
        size_labels = [self._format_size_label(s) for s in BLOCK_SIZE_OPTIONS]
        if self._size_var.get() not in size_labels:
            size_labels.append(self._size_var.get())
        ttk.Combobox(
            frame,
            textvariable=self._size_var,
            values=size_labels,
            state="readonly",
            width=26,
        ).grid(row=5, column=1, sticky="w", padx=(8, 0), pady=4)

        # Timestamp jitter
        ttk.Checkbutton(
            frame,
            text="Randomize modification times (days):",
            variable=self._jitter_var,
            command=self._update_days_state,
        ).grid(row=6, column=0, sticky="w", pady=(8, 4))
        self._days_spin = ttk.Spinbox(
            frame, from_=1, to=3650, textvariable=self._days_var, width=10
        )
        self._days_spin.grid(row=6, column=1, sticky="w", padx=(8, 0), pady=(8, 4))

        info = (
            "Existing files are never overwritten. "
            "All containers are created with an identical encryption structure and the exact same size."
        )
        ttk.Label(frame, text=info, wraplength=430, foreground="#444444").grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(8, 12)
        )

        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=8, column=0, columnspan=2, sticky="e")
        ttk.Button(btn_frame, text="Close", command=self.destroy).pack(
            side="right", padx=(6, 0)
        )
        ttk.Button(btn_frame, text="Generate Fake Containers", command=self._generate).pack(
            side="right"
        )

        self.bind("<Escape>", lambda _e: self.destroy())
        self._center_over_parent(parent)

    @staticmethod
    def _format_size_label(block_size: int) -> str:
        total_bytes = HEADER_STRUCT.size + block_size + 16
        return f"{block_size // 1024} KiB ({total_bytes} B)"

    @staticmethod
    def _parse_size_label(label: str) -> int:
        kib = int(label.split()[0])
        return kib * 1024

    def _center_over_parent(self, parent: tk.Misc) -> None:
        self.update_idletasks()
        px = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(0, px)}+{max(0, py)}")

    def _browse_dir(self) -> None:
        chosen = filedialog.askdirectory(
            title="Select Folder for Fake Containers",
            initialdir=self._dir_var.get() or str(Path.home()),
            parent=self,
        )
        if chosen:
            self._dir_var.set(chosen)

    def _update_prefix_state(self) -> None:
        state = "normal" if self._mode_var.get() == "sequential" else "disabled"
        self._prefix_entry.config(state=state)

    def _update_days_state(self) -> None:
        state = "normal" if self._jitter_var.get() else "disabled"
        self._days_spin.config(state=state)

    def _generate(self) -> None:
        target_dir = Path(self._dir_var.get().strip())
        if not target_dir.is_dir():
            messagebox.showerror(
                "Invalid Folder",
                "The selected target folder does not exist.",
                parent=self,
            )
            return

        try:
            count = int(self._count_var.get())
        except (ValueError, tk.TclError):
            messagebox.showerror("Error", "Please enter a valid count (1–1000).", parent=self)
            return

        if not (1 <= count <= 1000):
            messagebox.showerror(
                "Invalid Count", "The count must be between 1 and 1000.", parent=self
            )
            return

        ext = self._ext_var.get().strip()
        if ext and not ext.startswith("."):
            ext = "." + ext

        prefix = self._prefix_var.get().strip()
        if self._mode_var.get() == "sequential" and any(
            ch in prefix for ch in r'\/:*?"<>|'
        ):
            messagebox.showerror(
                "Invalid Prefix",
                "The prefix contains invalid filename characters.",
                parent=self,
            )
            return

        block_size = self._parse_size_label(self._size_var.get())
        use_jitter = self._jitter_var.get()
        try:
            max_days = max(1, int(self._days_var.get()))
        except (ValueError, tk.TclError):
            max_days = 180

        now = time.time()
        max_offset = max_days * 86400
        created = 0
        seq_index = 1
        pad_width = max(3, len(str(count)))

        self.config(cursor="watch")
        self.update_idletasks()

        try:
            while created < count:
                if self._mode_var.get() == "sequential":
                    filename = f"{prefix}{seq_index:0{pad_width}d}{ext}"
                    seq_index += 1
                else:
                    filename = f"{secrets.token_hex(6)}{ext}"

                file_path = target_dir / filename
                if file_path.exists():
                    continue  # Never overwrite an existing (e.g. real) vault

                blob = build_fake_container(block_size=block_size)
                with open(file_path, "wb") as f:
                    f.write(blob)

                if use_jitter:
                    ts = now - secrets.randbelow(max_offset)
                    os.utime(file_path, (ts, ts))

                created += 1
        except OSError as exc:
            messagebox.showerror(
                "Write Error",
                f"Fake container generation was interrupted ({created}/{count} created):\n{exc}",
                parent=self,
            )
            return
        finally:
            self.config(cursor="")

        total_bytes = HEADER_STRUCT.size + block_size + 16
        messagebox.showinfo(
            "Done",
            f"Created {created} fake containers in:\n{target_dir}\n\n"
            f"File size: {total_bytes} bytes each.",
            parent=self,
        )
        self.destroy()


# =============================================================================
# Entry row widget model
# =============================================================================

@dataclass
class EntryRow:
    frame: ttk.Frame
    site_var: tk.StringVar
    user_var: tk.StringVar
    pass_var: tk.StringVar
    pass_entry: ttk.Entry
    show_btn: ttk.Button
    hidden: bool = True


# =============================================================================
# Main application
# =============================================================================

class PassContainerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("820x480")
        self.root.minsize(740, 380)

        # In-memory transparent 1x1 icon (no %TEMP% file leak, cross-platform)
        self._icon_img = tk.PhotoImage(width=1, height=1)
        self.root.iconphoto(True, self._icon_img)

        # Session state
        self._unlocked = False
        self._current_path: Path | None = None
        self._master_password: str | None = None
        self._extra_code: str = ""
        self._block_size: int = DEFAULT_BLOCK_SIZE
        self._is_modified = False
        self._loading = False
        self._rows: list[EntryRow] = []

        # Clipboard auto-clear tracking
        self._clipboard_timer_id: str | None = None
        self._last_copied_text: str | None = None

        self._build_menu()
        self._build_ui()
        self._bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self._on_closing)

        self._set_vault_state(unlocked=False)

    # ------------------------------------------------------------------ UI --

    def _build_menu(self) -> None:
        self._menubar = tk.Menu(self.root)
        self.root.config(menu=self._menubar)

        self._file_menu = tk.Menu(self._menubar, tearoff=0)
        self._menubar.add_cascade(label="File", menu=self._file_menu)
        self._file_menu.add_command(
            label="New Vault", accelerator="Ctrl+N", command=self.new_vault
        )
        self._file_menu.add_command(
            label="Open Vault...", accelerator="Ctrl+O", command=self.open_vault
        )
        self._file_menu.add_separator()
        self._file_menu.add_command(
            label="Save", accelerator="Ctrl+S", command=self.save_vault
        )
        self._file_menu.add_command(
            label="Save As...", accelerator="Ctrl+Shift+S", command=self.save_vault_as
        )
        self._file_menu.add_command(
            label="Change Master Password...", command=self.change_master_password
        )
        self._file_menu.add_separator()
        self._file_menu.add_command(
            label="Lock Vault", accelerator="Ctrl+L", command=self.lock_vault
        )
        self._file_menu.add_command(label="Exit", command=self._on_closing)

        self._tools_menu = tk.Menu(self._menubar, tearoff=0)
        self._menubar.add_cascade(label="Tools", menu=self._tools_menu)
        self._tools_menu.add_command(
            label="Generate Fake Password Containers...",
            command=self.open_fake_generator,
        )

    def _build_ui(self) -> None:
        # Locked overlay frame
        self._locked_frame = ttk.Frame(self.root, padding=24)
        ttk.Label(
            self._locked_frame,
            text="PassContainer v2.0",
            font=("Segoe UI", 16, "bold"),
        ).pack(pady=(60, 8))
        ttk.Label(
            self._locked_frame,
            text="Open an existing container file or create a new vault to get started.",
        ).pack(pady=(0, 18))
        btn_bar = ttk.Frame(self._locked_frame)
        btn_bar.pack()
        ttk.Button(btn_bar, text="Open Vault...", command=self.open_vault).pack(
            side="left", padx=6
        )
        ttk.Button(btn_bar, text="New Vault", command=self.new_vault).pack(
            side="left", padx=6
        )
        ttk.Button(
            btn_bar,
            text="Generate Fake Containers...",
            command=self.open_fake_generator,
        ).pack(side="left", padx=6)

        # Unlocked notebook
        self._notebook = ttk.Notebook(self.root)
        self._tab_passwords = ttk.Frame(self._notebook, padding=8)
        self._tab_notes = ttk.Frame(self._notebook, padding=8)
        self._notebook.add(self._tab_passwords, text="Passwords")
        self._notebook.add(self._tab_notes, text="Notes")

        # Column headers
        header = ttk.Frame(self._tab_passwords)
        header.pack(fill="x", pady=(0, 4))
        ttk.Label(header, text="Site", width=22, font=("Segoe UI", 10, "bold")).pack(
            side="left", padx=(4, 6)
        )
        ttk.Label(
            header, text="Username", width=24, font=("Segoe UI", 10, "bold")
        ).pack(side="left", padx=(0, 58))
        ttk.Label(
            header, text="Password", width=24, font=("Segoe UI", 10, "bold")
        ).pack(side="left")

        # Scrollable container for dynamic entry rows
        list_container = ttk.Frame(self._tab_passwords)
        list_container.pack(fill="both", expand=True)

        self._canvas = tk.Canvas(list_container, highlightthickness=0)
        scrollbar = ttk.Scrollbar(
            list_container, orient="vertical", command=self._canvas.yview
        )
        self._rows_frame = ttk.Frame(self._canvas)

        self._rows_frame.bind(
            "<Configure>",
            lambda _e: self._canvas.configure(scrollregion=self._canvas.bbox("all")),
        )
        self._canvas_window = self._canvas.create_window(
            (0, 0), window=self._rows_frame, anchor="nw"
        )
        self._canvas.configure(yscrollcommand=scrollbar.set)

        self._canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Mousewheel scrolling when cursor hovers over password list
        self._canvas.bind("<Enter>", self._bind_mousewheel)
        self._canvas.bind("<Leave>", self._unbind_mousewheel)

        # Bottom row controls
        controls = ttk.Frame(self._tab_passwords)
        controls.pack(fill="x", pady=(8, 0))
        ttk.Button(
            controls, text="+ Add Row", command=lambda: self._add_row(mark_dirty=True)
        ).pack(side="left")

        # Notes tab (multiline Text + scrollbar)
        notes_frame = ttk.Frame(self._tab_notes)
        notes_frame.pack(fill="both", expand=True)
        self._notes_text = tk.Text(notes_frame, wrap="word", undo=True)
        notes_scroll = ttk.Scrollbar(
            notes_frame, orient="vertical", command=self._notes_text.yview
        )
        self._notes_text.configure(yscrollcommand=notes_scroll.set)
        self._notes_text.pack(side="left", fill="both", expand=True)
        notes_scroll.pack(side="right", fill="y")
        self._notes_text.bind("<<Modified>>", self._on_notes_modified)

        # Status bar
        self._status_var = tk.StringVar(value="Locked")
        status_bar = ttk.Label(
            self.root,
            textvariable=self._status_var,
            relief="sunken",
            anchor="w",
            padding=(8, 3),
        )
        status_bar.pack(side="bottom", fill="x")

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Control-n>", lambda _e: self.new_vault())
        self.root.bind("<Control-o>", lambda _e: self.open_vault())
        self.root.bind("<Control-s>", lambda _e: self.save_vault())
        self.root.bind("<Control-S>", lambda _e: self.save_vault_as())
        self.root.bind("<Control-l>", lambda _e: self.lock_vault())

    def _bind_mousewheel(self, _event: tk.Event) -> None:
        self._canvas.bind_all("<MouseWheel>", self._on_mousewheel)
        self._canvas.bind_all("<Button-4>", self._on_mousewheel_linux)
        self._canvas.bind_all("<Button-5>", self._on_mousewheel_linux)

    def _unbind_mousewheel(self, _event: tk.Event) -> None:
        self._canvas.unbind_all("<MouseWheel>")
        self._canvas.unbind_all("<Button-4>")
        self._canvas.unbind_all("<Button-5>")

    def _on_mousewheel(self, event: tk.Event) -> None:
        self._canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _on_mousewheel_linux(self, event: tk.Event) -> None:
        direction = -1 if event.num == 4 else 1
        self._canvas.yview_scroll(direction, "units")

    # ------------------------------------------------------------ Row mgmt --

    def _add_row(
        self,
        site: str = "",
        username: str = "",
        password: str = "",
        mark_dirty: bool = False,
    ) -> EntryRow:
        row_frame = ttk.Frame(self._rows_frame)
        row_frame.pack(fill="x", pady=2)

        site_var = tk.StringVar(value=site)
        user_var = tk.StringVar(value=username)
        pass_var = tk.StringVar(value=password)

        site_entry = ttk.Entry(row_frame, textvariable=site_var, width=22)
        site_entry.pack(side="left", padx=(2, 6))

        user_entry = ttk.Entry(row_frame, textvariable=user_var, width=24)
        user_entry.pack(side="left", padx=(0, 4))

        ttk.Button(
            row_frame,
            text="Copy",
            width=5,
            command=lambda v=user_var: self._copy_to_clipboard(v.get(), "username"),
        ).pack(side="left", padx=(0, 8))

        pass_entry = ttk.Entry(row_frame, textvariable=pass_var, width=24, show="*")
        pass_entry.pack(side="left", padx=(0, 4))

        ttk.Button(
            row_frame,
            text="Copy",
            width=5,
            command=lambda v=pass_var: self._copy_to_clipboard(v.get(), "password"),
        ).pack(side="left", padx=(0, 4))

        row = EntryRow(
            frame=row_frame,
            site_var=site_var,
            user_var=user_var,
            pass_var=pass_var,
            pass_entry=pass_entry,
            show_btn=ttk.Button(row_frame, text="Show", width=5),
        )
        row.show_btn.configure(command=lambda r=row: self._toggle_row_password(r))
        row.show_btn.pack(side="left", padx=(0, 4))

        ttk.Button(
            row_frame,
            text="×",
            width=3,
            command=lambda r=row: self._remove_row(r),
        ).pack(side="left")

        site_var.trace_add("write", lambda *_a: self._mark_modified())
        user_var.trace_add("write", lambda *_a: self._mark_modified())
        pass_var.trace_add("write", lambda *_a: self._mark_modified())

        self._rows.append(row)
        if mark_dirty:
            self._mark_modified()
        return row

    def _remove_row(self, row: EntryRow) -> None:
        if row in self._rows:
            self._rows.remove(row)
            row.frame.destroy()
            self._mark_modified()

    def _toggle_row_password(self, row: EntryRow) -> None:
        if row.hidden:
            row.pass_entry.config(show="")
            row.show_btn.config(text="Hide")
            row.hidden = False
        else:
            row.pass_entry.config(show="*")
            row.show_btn.config(text="Show")
            row.hidden = True

    def _clear_widgets(self) -> None:
        self._loading = True
        try:
            for row in self._rows:
                row.frame.destroy()
            self._rows.clear()
            self._notes_text.delete("1.0", "end")
            self._notes_text.edit_modified(False)
            self._is_modified = False
        finally:
            self._loading = False

    def _collect_data(self) -> tuple[list[dict[str, str]], str]:
        entries: list[dict[str, str]] = []
        for row in self._rows:
            site = row.site_var.get()
            user = row.user_var.get()
            passwd = row.pass_var.get()
            if site or user or passwd:
                entries.append({"site": site, "username": user, "password": passwd})
        notes = self._notes_text.get("1.0", "end-1c")
        return entries, notes

    # -------------------------------------------------------- State & dirt --

    def _set_vault_state(self, unlocked: bool) -> None:
        self._unlocked = unlocked
        menu_state = "normal" if unlocked else "disabled"
        for label in ("Save", "Save As...", "Change Master Password...", "Lock Vault"):
            self._file_menu.entryconfig(label, state=menu_state)

        if unlocked:
            self._locked_frame.pack_forget()
            self._notebook.pack(fill="both", expand=True)
            self._notebook.select(0)
        else:
            self._notebook.pack_forget()
            self._locked_frame.pack(fill="both", expand=True)

        self._update_title_and_status()

    def _mark_modified(self) -> None:
        if not self._loading and self._unlocked and not self._is_modified:
            self._is_modified = True
            self._update_title_and_status()

    def _on_notes_modified(self, _event: tk.Event) -> None:
        if self._notes_text.edit_modified():
            if not self._loading and self._unlocked:
                self._mark_modified()
            self._notes_text.edit_modified(False)

    def _update_title_and_status(self, message: str | None = None) -> None:
        if not self._unlocked:
            self.root.title(APP_TITLE)
            self._status_var.set(message or "Locked")
            return

        name = self._current_path.name if self._current_path else "New Vault"
        star = "*" if self._is_modified else ""
        self.root.title(f"{name}{star} — {APP_TITLE}")

        if message:
            self._status_var.set(message)
        else:
            state_txt = "Unsaved changes" if self._is_modified else "Saved"
            self._status_var.set(f"{name} | {state_txt} | Block size: {self._block_size // 1024} KiB")

    def _confirm_discard_changes(self) -> bool:
        if not self._unlocked or not self._is_modified:
            return True
        return messagebox.askyesno(
            "Unsaved Changes",
            "The vault has unsaved changes. Do you want to discard them?",
            parent=self.root,
        )

    # ----------------------------------------------------------- Clipboard --

    def _copy_to_clipboard(self, text: str, label: str) -> None:
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._last_copied_text = text

        if self._clipboard_timer_id is not None:
            self.root.after_cancel(self._clipboard_timer_id)

        self._clipboard_timer_id = self.root.after(
            CLIPBOARD_CLEAR_SECONDS * 1000, self._clear_clipboard_if_unchanged
        )
        self._update_title_and_status(
            f"Copied {label} (clipboard will clear in {CLIPBOARD_CLEAR_SECONDS} s)"
        )

    def _clear_clipboard_if_unchanged(self) -> None:
        self._clipboard_timer_id = None
        if self._last_copied_text is None:
            return
        try:
            current = self.root.clipboard_get()
        except tk.TclError:
            current = None
        if current == self._last_copied_text:
            self.root.clipboard_clear()
            self._update_title_and_status("Clipboard cleared automatically")
        self._last_copied_text = None

    # -------------------------------------------------------- Vault actions --

    def new_vault(self) -> None:
        if not self._confirm_discard_changes():
            return

        self._clear_widgets()
        self._current_path = None
        self._master_password = None
        self._extra_code = ""
        self._block_size = DEFAULT_BLOCK_SIZE

        self._loading = True
        try:
            for _ in range(DEFAULT_ROW_COUNT):
                self._add_row()
        finally:
            self._loading = False

        self._is_modified = False
        self._set_vault_state(unlocked=True)
        self._update_title_and_status("New vault created (save to set a master password)")

    def open_vault(self) -> None:
        if not self._confirm_discard_changes():
            return

        filepath = filedialog.askopenfilename(
            title="Open PassContainer Vault",
            filetypes=FILE_TYPES,
            parent=self.root,
        )
        if not filepath:
            return

        dlg = CredentialsDialog(
            self.root,
            title="Open Vault",
            prompt=f"Enter the master password for:\n{Path(filepath).name}",
            confirm=False,
        )
        self.root.wait_window(dlg)
        if dlg.result is None:
            return

        password, extra_code = dlg.result

        self.root.config(cursor="watch")
        self._update_title_and_status("Decrypting...")
        self.root.update_idletasks()

        try:
            blob = Path(filepath).read_bytes()
            entries, notes, padded_len = unpack_container(blob, password, extra_code)
        except PermissionError as exc:
            messagebox.showerror("Access Denied", str(exc), parent=self.root)
            self._update_title_and_status()
            return
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            messagebox.showerror("Open Error", str(exc), parent=self.root)
            self._update_title_and_status()
            return
        finally:
            self.root.config(cursor="")

        # Load into UI only after decryption succeeded
        self._clear_widgets()
        self._loading = True
        try:
            for item in entries:
                self._add_row(item["site"], item["username"], item["password"])
            while len(self._rows) < DEFAULT_ROW_COUNT:
                self._add_row()
            self._notes_text.insert("1.0", notes)
            self._notes_text.edit_modified(False)
        finally:
            self._loading = False

        self._current_path = Path(filepath)
        self._master_password = password
        self._extra_code = extra_code
        self._block_size = max(DEFAULT_BLOCK_SIZE, padded_len)
        self._is_modified = False
        self._set_vault_state(unlocked=True)

    def save_vault(self) -> None:
        if not self._unlocked:
            return
        if self._current_path is None or self._master_password is None:
            self.save_vault_as()
            return
        self._write_vault_to_disk(
            self._current_path, self._master_password, self._extra_code
        )

    def save_vault_as(self) -> None:
        if not self._unlocked:
            return

        password = self._master_password
        extra_code = self._extra_code

        if password is None:
            dlg = CredentialsDialog(
                self.root,
                title="Set Master Password",
                prompt="Set a master password and an optional extra code for the new vault.",
                confirm=True,
            )
            self.root.wait_window(dlg)
            if dlg.result is None:
                return
            password, extra_code = dlg.result

        filepath = filedialog.asksaveasfilename(
            title="Save PassContainer Vault",
            defaultextension=FILE_EXTENSION,
            filetypes=FILE_TYPES,
            initialfile=self._current_path.name if self._current_path else "vault.pcv",
            parent=self.root,
        )
        if not filepath:
            return

        target = Path(filepath)
        if self._write_vault_to_disk(target, password, extra_code):
            self._current_path = target
            self._master_password = password
            self._extra_code = extra_code
            self._update_title_and_status("Vault saved")

    def _write_vault_to_disk(
        self, target: Path, password: str, extra_code: str
    ) -> bool:
        entries, notes = self._collect_data()

        self.root.config(cursor="watch")
        self._update_title_and_status("Encrypting and saving...")
        self.root.update_idletasks()

        try:
            blob = pack_container(
                entries=entries,
                notes=notes,
                password=password,
                extra_code=extra_code,
                block_size=self._block_size,
            )
            atomic_write_bytes(target, blob)
        except OSError as exc:
            messagebox.showerror(
                "Save Error", f"Failed to save file:\n{exc}", parent=self.root
            )
            self._update_title_and_status()
            return False
        finally:
            self.root.config(cursor="")

        self._is_modified = False
        self._notes_text.edit_modified(False)
        self._update_title_and_status(f"Saved ({len(blob)} bytes)")
        return True

    def change_master_password(self) -> None:
        if not self._unlocked:
            return

        dlg = CredentialsDialog(
            self.root,
            title="Change Master Password",
            prompt="Enter a new master password and an optional extra code.\n"
            "The change takes effect in the file the next time you save.",
            confirm=True,
        )
        self.root.wait_window(dlg)
        if dlg.result is None:
            return

        self._master_password, self._extra_code = dlg.result
        self._is_modified = True
        self._update_title_and_status(
            "Master password changed in memory — remember to save the vault (Ctrl+S)"
        )

    def lock_vault(self) -> None:
        if not self._unlocked:
            return
        if not self._confirm_discard_changes():
            return

        self._clear_clipboard_if_unchanged()
        self._clear_widgets()
        self._current_path = None
        self._master_password = None
        self._extra_code = ""
        self._block_size = DEFAULT_BLOCK_SIZE
        self._set_vault_state(unlocked=False)

    def open_fake_generator(self) -> None:
        dlg = FakeContainerDialog(self.root, default_block_size=self._block_size)
        self.root.wait_window(dlg)

    def _on_closing(self) -> None:
        if not self._confirm_discard_changes():
            return
        if self._clipboard_timer_id is not None:
            self.root.after_cancel(self._clipboard_timer_id)
        self._clear_clipboard_if_unchanged()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    PassContainerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
