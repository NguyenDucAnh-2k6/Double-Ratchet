"""Interactive Government Escrow terminal.

Holds the real government private key d_G and decrypts intercepted packets
using the exact gov_decrypt() procedure from tests/test_messenger.py.
"""

from __future__ import annotations

import argparse
import socket
import threading
from typing import Any

from common import (
    BLUE,
    BOLD,
    DEFAULT_HOST,
    DEFAULT_PORT,
    DIM,
    GREEN,
    MAGENTA,
    RED,
    RESET,
    YELLOW,
    JsonLineReader,
    b64d,
    decode_ciphertext,
    decode_header,
    gov_decrypt,
    send_json,
    short_hex,
)


class GovernmentCLI:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.gov_priv: bytes | None = None
        self.lock = threading.Lock()
        self.packets: dict[int, dict[str, Any]] = {}
        self.running = True

    def _p(self, msg: str) -> None:
        print(msg, flush=True)

    def _print_banner(self) -> None:
        self._p(f"{BOLD}{BLUE}╔══════════════════════════════════════════════╗{RESET}")
        self._p(f"{BOLD}{BLUE}║  GOVERNMENT — Lawful Escrow Decryption       ║{RESET}")
        self._p(f"{BOLD}{BLUE}║  Priv: holds gov_private_key (d_G)           ║{RESET}")
        self._p(f"{BOLD}{BLUE}╚══════════════════════════════════════════════╝{RESET}")
        self._p(f"{DIM}Auto-decrypts captured packets via (v_gov, c_gov, iv_gov). Commands: list, decrypt <id|all>, leak, help, quit{RESET}\n")

    def _print_help(self) -> None:
        self._p(f"{BOLD}Government Commands:{RESET}")
        self._p("  list               Show captured wire packets")
        self._p("  decrypt <id|all>   Re-decrypt packet(s) with d_G")
        self._p("  leak               Simulate d_G compromise (send key to adversary)")
        self._p("  help | quit")

    def _decrypt_packet(self, pkt: dict[str, Any]) -> tuple[bool, str]:
        if self.gov_priv is None:
            return False, "gov_private_key not loaded"
        try:
            hdr = decode_header(pkt["header"])
            ct = decode_ciphertext(pkt["ciphertext"])
            return True, gov_decrypt(self.gov_priv, hdr, ct)
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    def _recv_loop(self, reader: JsonLineReader) -> None:
        try:
            while self.running:
                msg = reader.recv()
                if msg is None:
                    self._p(f"{YELLOW}[SYS] Disconnected from broker.{RESET}")
                    self.running = False
                    break
                mtype = msg.get("type")
                if mtype == "welcome":
                    self.gov_priv = b64d(msg["gov_private_key"])
                    self._p(f"{DIM}[GOV] Loaded d_G ({short_hex(self.gov_priv)}). Ready for escrow tap.{RESET}")
                elif mtype == "wire_tap":
                    pkt = msg["packet"]
                    pid = pkt["pkt_id"]
                    tag = pkt.get("tag", "normal")
                    tag_info = f" [{tag}]" if tag != "normal" else ""
                    with self.lock:
                        self.packets[pid] = pkt
                    ok, result = self._decrypt_packet(pkt)
                    if ok:
                        self._p(
                            f"{BLUE}[ESCROW #{pid}]{RESET} {pkt['from']}->{pkt['to']} "
                            f"(n={pkt['header']['n']}){tag_info}: {GREEN}{result}{RESET}"
                        )
                    else:
                        self._p(
                            f"{BLUE}[ESCROW #{pid}]{RESET} {pkt['from']}->{pkt['to']}{tag_info}: "
                            f"{RED}DECRYPT FAILED ({result}){RESET}"
                        )
                elif mtype == "event":
                    self._p(f"{MAGENTA}[ALERT] {msg['text']}{RESET}")
        except OSError:
            self.running = False

    def run(self) -> None:
        self._print_banner()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.host, self.port))
        self.sock = sock
        reader = JsonLineReader(sock)
        t = threading.Thread(target=self._recv_loop, args=(reader,), daemon=True)
        t.start()
        send_json(sock, {"type": "register", "role": "government"})

        try:
            while self.running:
                try:
                    raw = input(f"{BLUE}gov>{RESET} ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not raw:
                    continue
                parts = raw.split()
                cmd = parts[0].lower()

                if cmd in ("quit", "exit"):
                    break
                if cmd == "help":
                    self._print_help()
                elif cmd == "list":
                    with self.lock:
                        items = [self.packets[k] for k in sorted(self.packets)]
                    if not items:
                        self._p(f"{DIM}(no packets tapped yet){RESET}")
                    for pkt in items:
                        self._p(f"  #{pkt['pkt_id']:<3} {pkt['from']:<5}->{pkt['to']:<5} n={pkt['header']['n']} tag={pkt.get('tag', 'normal')}")
                elif cmd == "decrypt" and len(parts) == 2:
                    with self.lock:
                        targets = sorted(self.packets.keys()) if parts[1] == "all" else [int(parts[1])]
                    for pid in targets:
                        pkt = self.packets.get(pid)
                        if not pkt:
                            self._p(f"{YELLOW}Packet #{pid} not found.{RESET}")
                            continue
                        ok, result = self._decrypt_packet(pkt)
                        color = GREEN if ok else RED
                        self._p(f"  #{pid}: {color}{result}{RESET}")
                elif cmd == "leak":
                    send_json(sock, {"type": "gov_leak"})
                    self._p(f"{BOLD}{MAGENTA}[ALERT] Simulated d_G leak sent to adversary!{RESET}")
                else:
                    self._p(f"{YELLOW}Unknown command. Type 'help'.{RESET}")
        finally:
            self.running = False
            try:
                sock.close()
            except OSError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Double Ratchet Government Escrow CLI")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    GovernmentCLI(args.host, args.port).run()


if __name__ == "__main__":
    main()
