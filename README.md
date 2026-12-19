# PassContainer v2.0

PassContainer is a portable, container-based desktop password vault built in Python and Tkinter as a coding and cryptography exercise. Unlike v1.0, it no longer relies on a separate `datapack.json` user database or custom character-mixing algorithms. Each `.pcv` vault file is completely self-contained and encrypted using standard, authenticated cryptography.

> **Note:** PassContainer is a personal learning project and has not undergone a third-party security audit. Do not rely on it as your sole replacement for audited, production-grade password managers.

## Security & Architecture

* **Key derivation (`Argon2id`):** Derives a 256-bit key directly from the master password using `Argon2id` with a fresh 16-byte random salt (`iterations=3`, `lanes=4`, `memory_cost=64 MiB`). An optional extra code can be supplied and is passed directly into `Argon2id`'s `secret` parameter without truncation.
* **Authenticated encryption (`AES-256-GCM`):** Encrypts vault contents with a fresh 12-byte random nonce. The full 43-byte binary header (`PCV2` magic, version, KDF parameters, salt, and nonce) is bound as Associated Authenticated Data (AAD), so any tampering with the header or ciphertext fails authentication.
* **Input parameter bounds:** When opening an untrusted file, KDF parameters in the header are checked against upper and lower safety limits (iterations `1–20`, lanes `1–16`, memory `8 MiB–1 GiB`) before deriving the key.
* **Fixed-bucket random padding:** Vault data is serialized as JSON, length-prefixed, and padded with cryptographically secure random bytes (`secrets.token_bytes`) to a fixed bucket boundary (default: 8 KiB plaintext → **8,251 bytes** total file size). This helps prevent file size from distinguishing real containers from fake ones.
* **Decoy containers:** The batch generator produces fake containers using the same header format, `Argon2id` parameters, and padded file size as real vaults, encrypted with a freshly generated throwaway 256-bit key so each decoy is computationally indistinguishable from a real encrypted container while still generating rapidly.
* **Safe file writes & clipboard handling:** Vaults are written atomically via a temporary sibling file (`os.fsync` + `os.replace`) to avoid corrupting existing files on interrupted saves. Copied usernames and passwords automatically clear from the clipboard after **20 seconds** if the clipboard content has not changed.

## How to Use PassContainer

1. Launch `PassContainer.pyw`.
2. Select **`File` -> `New Vault`** (`Ctrl+N`) to open an empty vault (8 rows by default; use `+ Lisää rivi` / `×` to add or remove rows, and switch to the **`Notes`** tab for multiline notes).
3. Select **`File` -> `Save`** (`Ctrl+S`) or **`File` -> `Save As...`** (`Ctrl+Shift+S`).
4. Set a master password (minimum 8 characters) and, optionally, an extra code. **Remember both**, as neither is stored anywhere and the vault cannot be recovered without them.
5. Choose where to save your `.pcv` vault file.
6. To reopen a vault later, select **`File` -> `Open Vault...`** (`Ctrl+O`) and enter your master password (and extra code, if used).
7. To change credentials, select **`File` -> `Change Master Password...`**. The new password takes effect in the file the next time you save (`Ctrl+S`).
8. Select **`File` -> `Lock Vault`** (`Ctrl+L`) when finished to clear the workspace and clipboard.

## Generating Fake Password Containers

1. Select **`Tools` -> `Generate Fake Password Containers...`**.
2. Choose a target folder and the number of decoy containers to create (`1–1000`).
3. Choose a naming style:
   * **Sequential:** prefix (default: `vault_`) + zero-padded number.
   * **Random:** random 12-character hex filenames.
4. Set the file extension (default: `.pcv`) and choose a **size bucket** matching your real vault:
   * `8 KiB` (`8,251` bytes)
   * `16 KiB` (`16,443` bytes)
   * `32 KiB` (`32,827` bytes)
   * `64 KiB` (`65,595` bytes)
5. Optionally enable modification-time jitter (`1–3650` days, default `180`) to spread file modification and access timestamps across the chosen period.
6. Click the generate button. Existing files in the target folder are never overwritten.

## Changes from v1.0

* Replaced `PyCryptodome`, `AES-CBC`, `PBKDF2`, `SHA-512` account hashes, and custom cipher/salt mixing functions with `cryptography` (`Argon2id` + `AES-256-GCM`).
* Removed the external `datapack.json` file so vaults are self-contained and portable across machines.
* Replaced fixed 8-row `splitlines()` storage with dynamic, scrollable rows and JSON serialization (fixes truncated multiline notes).
* Fixed the broken username/password change flows, the global `user` variable shadowing bug during saving, premature clearing when canceling file open dialogs, bare `except:` blocks, and the leaked temporary icon file.
* Added unsaved-change tracking across all entry fields and notes, keyboard shortcuts (`Ctrl+N`, `Ctrl+O`, `Ctrl+S`, `Ctrl+Shift+S`, `Ctrl+L`), automatic clipboard clearing, and batch fake container generation with size-bucket padding.

## Limitations & Notes

* **Real vault size vs. decoys:** If a real vault's JSON data exceeds 8 KiB, it automatically grows to the next bucket size multiple (16 KiB, 32 KiB, etc.). Select the matching bucket size in the fake container generator so decoys remain the same size.
* **Windows timestamps:** Timestamp jitter uses `os.utime()`, which updates modification and access times but does not alter NTFS file creation timestamps on Windows.
* **Memory handling:** While a vault is unlocked, the master password remains in Python memory until the vault is locked or the application closes.

## Requirements & Installation

* **Python 3.10+** (built for Python 3.13; includes `tkinter` on Windows)
* **`cryptography >= 44.0.0`** (provides `Argon2id` and `AES-GCM` with prebuilt Windows wheels)

Standard library modules used include `json`, `os`, `secrets`, `string`, `struct`, `time`, and `tkinter`.

Install or upgrade the required dependency:

```bash
pip install --upgrade cryptography
```

Run the application:

```bash
python PassContainer.pyw
```

**© Data Animal 2025**
