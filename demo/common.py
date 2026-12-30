"""Shared helpers for the 4-actor Double Ratchet WSL terminal demo."""

from __future__ import annotations

import base64
import json
import os
import socket
import sys
from typing import Any

# Ensure both repo root (for `src.lib` / `src.messenger`) and `src/` (for `lib`
# imported inside `src/messenger.py`) are importable without modifying src/.
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(ROOT_DIR, "src")
for _p in (SRC_DIR, ROOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from src.lib import (  # noqa: E402
    compute_dh,
    decrypt_with_gcm,
    gov_encryption_data_str,
    hmac_to_aes_key,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9100

# ANSI colors (readable on dark terminals)
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def short_hex(data: bytes | None, n: int = 6) -> str:
    if data is None:
        return "None"
    h = data.hex()
    return f"{h[: n * 2]}…" if len(h) > n * 2 else h


def encode_header(header: dict[str, Any]) -> dict[str, Any]:
    return {
        "dh": b64e(header["dh"]),
        "pn": header["pn"],
        "n": header["n"],
        "receiver_iv": b64e(header["receiver_iv"]),
        "v_gov": b64e(header["v_gov"]),
        "c_gov": [b64e(header["c_gov"][0]), b64e(header["c_gov"][1])],
        "iv_gov": b64e(header["iv_gov"]),
    }


def decode_header(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "dh": b64d(raw["dh"]),
        "pn": int(raw["pn"]),
        "n": int(raw["n"]),
        "receiver_iv": b64d(raw["receiver_iv"]),
        "v_gov": b64d(raw["v_gov"]),
        "c_gov": (b64d(raw["c_gov"][0]), b64d(raw["c_gov"][1])),
        "iv_gov": b64d(raw["iv_gov"]),
    }


def encode_ciphertext(ct: tuple[bytes, bytes]) -> list[str]:
    return [b64e(ct[0]), b64e(ct[1])]


def decode_ciphertext(raw: list[str] | tuple[str, str]) -> tuple[bytes, bytes]:
    return (b64d(raw[0]), b64d(raw[1]))


def encode_cert(cert: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": cert["username"],
        "public_key": b64e(cert["public_key"]),
    }


def decode_cert(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": raw["username"],
        "public_key": b64d(raw["public_key"]),
    }


def gov_decrypt(gov_private_key: bytes, header: dict[str, Any], ciphertext: tuple[bytes, bytes]) -> str:
    """Same algorithm as gov_decrypt() in tests/test_messenger.py."""
    for field in ("v_gov", "c_gov", "iv_gov"):
        if field not in header:
            raise ValueError(f"Header missing '{field}'")
    gov_key = compute_dh(gov_private_key, header["v_gov"])
    gov_key = hmac_to_aes_key(gov_key, gov_encryption_data_str)
    master_key = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
    return decrypt_with_gcm(master_key, ciphertext, header["receiver_iv"], str(header))


def send_json(sock: socket.socket, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    sock.sendall(line.encode("utf-8"))


class JsonLineReader:
    """Buffered line-by-line JSON reader for a TCP socket."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = b""

    def recv(self) -> dict[str, Any] | None:
        while b"\n" not in self._buf:
            chunk = self._sock.recv(65536)
            if not chunk:
                return None
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        if not line.strip():
            return self.recv()
        return json.loads(line.decode("utf-8"))
