"""Where the LLM API key typed into the web panel is kept: never in ``state.json``.

Backends, first usable wins:

1. **keyring** (optional ``keyring`` package): Windows Credential Manager,
   macOS Keychain, Secret Service (GNOME Keyring / KWallet) on Linux.
   Insecure keyring backends (``fail``, ``null``, plaintext files) are refused.
2. **Windows DPAPI** via ``ctypes`` (no extra package): the key is encrypted for
   the current Windows user and the ciphertext is written to
   ``~/.argus/llm_key.dpapi``; only that user on that machine can decrypt it.
3. **unavailable** (headless container, CI): saving fails with a clear message
   suggesting ``ANTHROPIC_API_KEY`` in the environment instead.

``state.json`` keeps only metadata: ``has_secret``, ``secret_backend`` and the
last four characters for the UI.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import logging
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Protocol

logger = logging.getLogger("argus.api.secrets")

SERVICE_NAME = "argus-sec"
DPAPI_FILE_NAME = "llm_key.dpapi"
_INSECURE_KEYRING_MODULES = ("keyring.backends.fail", "keyring.backends.null")


class SecretStoreError(Exception):
    """Saving, reading or deleting the secret failed (message is safe to show)."""


class SecretStore(Protocol):
    name: str
    label: str
    available: bool

    def get(self) -> str | None: ...
    def set(self, value: str) -> None: ...
    def delete(self) -> None: ...


def account_name(state_dir: Path) -> str:
    """One credential per state directory (tests and second profiles stay apart)."""
    digest = hashlib.sha256(str(Path(state_dir).expanduser().absolute()).encode("utf-8")).hexdigest()[:12]
    return f"llm-api-key-{digest}"


# --------------------------------------------------------------------------- #
# keyring
# --------------------------------------------------------------------------- #
def _load_keyring() -> ModuleType | None:
    try:
        import keyring  # type: ignore[import-not-found]
    except Exception:  # ImportError, or a broken backend config at import time
        return None
    return keyring


def keyring_is_secure(module: ModuleType) -> bool:
    try:
        backend = module.get_keyring()
    except Exception:
        return False
    cls = type(backend)
    if cls.__module__ in _INSECURE_KEYRING_MODULES or "plaintext" in cls.__name__.lower():
        return False
    try:
        return float(getattr(backend, "priority", 0)) > 0
    except Exception:
        return False


class KeyringStore:
    name = "keyring"
    available = True

    def __init__(self, module: ModuleType, account: str) -> None:
        self._keyring = module
        self._account = account
        backend = module.get_keyring()
        self.label = getattr(backend, "name", None) or type(backend).__name__

    def get(self) -> str | None:
        try:
            return self._keyring.get_password(SERVICE_NAME, self._account)
        except Exception as exc:
            logger.warning("keyring read failed: %s", type(exc).__name__)
            return None

    def set(self, value: str) -> None:
        try:
            self._keyring.set_password(SERVICE_NAME, self._account, value)
        except Exception as exc:
            raise SecretStoreError(f"the system keyring refused to store the key ({type(exc).__name__})") from None

    def delete(self) -> None:
        try:
            if self._keyring.get_password(SERVICE_NAME, self._account) is not None:
                self._keyring.delete_password(SERVICE_NAME, self._account)
        except Exception as exc:
            raise SecretStoreError(f"the system keyring refused to delete the key ({type(exc).__name__})") from None


# --------------------------------------------------------------------------- #
# Windows DPAPI (ctypes, no pywin32 needed)
# --------------------------------------------------------------------------- #
class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


_CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _blob(data: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char]]:
    buffer = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer


def _dpapi_call(protect: bool, data: bytes) -> bytes:  # pragma: no cover - Windows only
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    entropy = SERVICE_NAME.encode("utf-8")
    blob_in, _keep_in = _blob(data)
    blob_entropy, _keep_entropy = _blob(entropy)
    blob_out = _DataBlob()
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    # Same argument layout for both: in, description, entropy, reserved, prompt, flags, out.
    ok = func(ctypes.byref(blob_in), None, ctypes.byref(blob_entropy), None, None,
              _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise OSError("DPAPI call failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_protect(data: bytes) -> bytes:  # pragma: no cover - Windows only
    return _dpapi_call(True, data)


def dpapi_unprotect(data: bytes) -> bytes:  # pragma: no cover - Windows only
    return _dpapi_call(False, data)


class DpapiStore:
    """Ciphertext from ``CryptProtectData`` in ``<state_dir>/llm_key.dpapi``."""

    name = "dpapi"
    label = "Windows DPAPI"
    available = True

    def __init__(
        self,
        state_dir: Path,
        protect: Callable[[bytes], bytes] = dpapi_protect,
        unprotect: Callable[[bytes], bytes] = dpapi_unprotect,
    ) -> None:
        self.path = Path(state_dir) / DPAPI_FILE_NAME
        self._protect = protect
        self._unprotect = unprotect

    def get(self) -> str | None:
        try:
            raw = base64.b64decode(self.path.read_bytes(), validate=True)
            return self._unprotect(raw).decode("utf-8")
        except FileNotFoundError:
            return None
        except Exception as exc:
            logger.warning("DPAPI read failed: %s", type(exc).__name__)
            return None

    def set(self, value: str) -> None:
        try:
            payload = base64.b64encode(self._protect(value.encode("utf-8")))
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp = tempfile.mkstemp(prefix=".key-", suffix=".tmp", dir=self.path.parent)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.replace(tmp, self.path)
        except Exception as exc:
            raise SecretStoreError(f"Windows DPAPI could not store the key ({type(exc).__name__})") from None

    def delete(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError as exc:
            raise SecretStoreError(f"could not delete the encrypted key ({type(exc).__name__})") from None


# --------------------------------------------------------------------------- #
# Nothing secure available
# --------------------------------------------------------------------------- #
UNAVAILABLE_MESSAGE = (
    "secure key storage is unavailable on this machine (no system keyring); "
    "set ANTHROPIC_API_KEY in the environment instead"
)


class UnavailableStore:
    name = "unavailable"
    label = "нет защищённого хранилища"
    available = False

    def get(self) -> str | None:
        return None

    def set(self, value: str) -> None:
        raise SecretStoreError(UNAVAILABLE_MESSAGE)

    def delete(self) -> None:
        return None


def select_secret_store(state_dir: Path) -> SecretStore:
    module = _load_keyring()
    if module is not None and keyring_is_secure(module):
        try:
            return KeyringStore(module, account_name(state_dir))
        except Exception:
            pass
    if os.name == "nt":  # pragma: no cover - Windows only
        return DpapiStore(state_dir)
    return UnavailableStore()
