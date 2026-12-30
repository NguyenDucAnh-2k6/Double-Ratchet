"""Interactive MITM Adversary (Mallory) terminal.

Has full wire visibility (ciphertext + headers), NO private keys (unless
government private key d_G is leaked to demonstrate Single Point of Failure).
"""

from __future__ import annotations

import argparse
import socket
import threading
from typing import Any

from common import (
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


class AdversaryCLI:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.lock = threading.Lock()
        self.packets: dict[int, dict[str, Any]] = {}
        self.queue: list[int] = []
        self.mode = "auto"
        self.leaked_gov_priv: bytes | None = None
        self.running = True

    def _p(self, msg: str) -> None:
        print(msg, flush=True)

    def _print_banner(self) -> None:
        self._p(f"{BOLD}{RED}╔══════════════════════════════════════════════╗{RESET}")
        self._p(f"{BOLD}{RED}║  ADVERSARY (Mallory) — MITM Wire Tapper      ║{RESET}")
        self._p(f"{BOLD}{RED}║  Priv: wire ciphertext/header ONLY (no keys) ║{RESET}")
        self._p(f"{BOLD}{RED}╚══════════════════════════════════════════════╝{RESET}")
        self._p(f"{DIM}Type 'help' for attack commands (mode, fwd, drop, reorder, tamper, replay, dos, fakecert, steal_gov){RESET}\n")

    def _print_help(self) -> None:
        self._p(f"{BOLD}Adversary Commands:{RESET}")
        self._p("  mode auto | mode intercept   Switch passthrough vs manual MITM queue")
        self._p("  list                         Show captured & queued packets")
        self._p("  fwd <id|all>                 Forward queued packet(s)")
        self._p("  drop <id>                    Drop packet (simulate lost message)")
        self._p("  reorder <id1> <id2> ...      Forward packets in custom order")
        self._p("  tamper ct <id>               Flip ciphertext byte & send")
        self._p("  tamper hdr <id>              Modify header['n'] & send (AD mismatch)")
        self._p("  tamper gov <id>              Corrupt c_gov & send")
        self._p("  replay <id>                  Replay previously seen packet")
        self._p("  wrong <id>                   Redirect packet to wrong recipient")
        self._p("  dos <id> [n]                 Forge header['n']=9999 (MAX_SKIP test)")
        self._p("  fakecert <alice|bob>         Send forged CA certificate to target")
        self._p("  steal_gov                    Simulate leaking gov d_G & decrypt all")
        self._p("  decrypt <id|all>             Decrypt using leaked d_G (if compromised)")
        self._p("  help | quit")

    def _try_decrypt_with_leaked(self, pkt: dict[str, Any]) -> str | None:
        if self.leaked_gov_priv is None:
            return None
        try:
            hdr = decode_header(pkt["header"])
            ct = decode_ciphertext(pkt["ciphertext"])
            return gov_decrypt(self.leaked_gov_priv, hdr, ct)
        except Exception as exc:
            return f"<decrypt failed: {exc}>"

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
                    self.mode = msg.get("mode", "auto")
                    if "gov_private_key" in msg:
                        self.leaked_gov_priv = b64d(msg["gov_private_key"])
                    self._p(f"{DIM}[WIRE] Connected. Mode={self.mode}{RESET}")
                elif mtype == "wire_tap":
                    pkt = msg["packet"]
                    pid = pkt["pkt_id"]
                    queued = msg.get("queued", False)
                    with self.lock:
                        self.packets[pid] = pkt
                        if queued and pid not in self.queue:
                            self.queue.append(pid)
                    hdr = pkt["header"]
                    ct_b64 = pkt["ciphertext"][0]
                    status = f"{YELLOW}[HELD]{RESET}" if queued else f"{DIM}[SEEN]{RESET}"
                    self._p(
                        f"{RED}[TAP #{pid}]{RESET} {status} {pkt['from']}->{pkt['to']} "
                        f"n={hdr['n']} pn={hdr['pn']} ct={ct_b64[:14]}…"
                    )
                    leaked_pt = self._try_decrypt_with_leaked(pkt)
                    if leaked_pt is not None:
                        self._p(f"  {MAGENTA}[LEAKED d_G DECRYPT]{RESET} {leaked_pt}")
                elif mtype == "gov_key_leaked":
                    self.leaked_gov_priv = b64d(msg["gov_private_key"])
                    self._p(f"{BOLD}{MAGENTA}[COMPROMISED] Obtained government private key d_G!{RESET}")
                    self._p(f"{MAGENTA}  Run 'decrypt all' to read EVERY captured message (past & future).{RESET}")
                elif mtype == "event":
                    self._p(f"{YELLOW}[EVENT] {msg['text']}{RESET}")
        except OSError:
            self.running = False

    def _list_packets(self) -> None:
        with self.lock:
            items = [self.packets[k] for k in sorted(self.packets)]
            qset = set(self.queue)
        if not items:
            self._p(f"{DIM}(no packets captured yet){RESET}")
            return
        self._p(f"{BOLD}Mode: {self.mode} | Leaked d_G: {'YES' if self.leaked_gov_priv else 'NO'}{RESET}")
        for pkt in items:
            pid = pkt["pkt_id"]
            hdr = pkt["header"]
            state = "QUEUED" if pid in qset else pkt.get("status", "seen")
            self._p(
                f"  #{pid:<3} {pkt['from']:<5} -> {pkt['to']:<5} "
                f"n={hdr['n']:<3} pn={hdr['pn']:<3} [{state}] ct={pkt['ciphertext'][0][:12]}…"
            )

    def _decrypt_cmd(self, arg: str) -> None:
        if self.leaked_gov_priv is None:
            self._p(f"{YELLOW}No leaked d_G yet. Run 'steal_gov' (or 'leak' on gov terminal) first.{RESET}")
            return
        with self.lock:
            targets = sorted(self.packets.keys()) if arg == "all" else [int(arg)]
        for pid in targets:
            pkt = self.packets.get(pid)
            if not pkt:
                self._p(f"{YELLOW}Packet #{pid} not found.{RESET}")
                continue
            pt = self._try_decrypt_with_leaked(pkt)
            self._p(f"  {MAGENTA}#{pid} {pkt['from']}->{pkt['to']}:{RESET} {pt}")

    def run(self) -> None:
        self._print_banner()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.host, self.port))
        self.sock = sock
        reader = JsonLineReader(sock)
        t = threading.Thread(target=self._recv_loop, args=(reader,), daemon=True)
        t.start()
        send_json(sock, {"type": "register", "role": "adversary"})

        try:
            while self.running:
                try:
                    raw = input(f"{RED}adv>{RESET} ").strip()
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
                    self._list_packets()
                elif cmd == "mode" and len(parts) == 2 and parts[1] in ("auto", "intercept"):
                    self.mode = parts[1]
                    send_json(sock, {"type": "adv_action", "action": "set_mode", "mode": parts[1]})
                elif cmd == "fwd" and len(parts) == 2:
                    if parts[1] == "all":
                        send_json(sock, {"type": "adv_action", "action": "fwd", "pkt_ids": "all"})
                        with self.lock:
                            self.queue.clear()
                    else:
                        pid = int(parts[1])
                        send_json(sock, {"type": "adv_action", "action": "fwd", "pkt_ids": [pid]})
                        with self.lock:
                            if pid in self.queue:
                                self.queue.remove(pid)
                elif cmd == "reorder" and len(parts) >= 2:
                    pids = [int(x) for x in parts[1:]]
                    for pid in pids:
                        send_json(sock, {"type": "adv_action", "action": "fwd", "pkt_ids": [pid]})
                        with self.lock:
                            if pid in self.queue:
                                self.queue.remove(pid)
                elif cmd == "drop" and len(parts) == 2:
                    pid = int(parts[1])
                    send_json(sock, {"type": "adv_action", "action": "drop", "pkt_id": pid})
                    with self.lock:
                        if pid in self.queue:
                            self.queue.remove(pid)
                elif cmd == "tamper" and len(parts) == 3 and parts[1] in ("ct", "hdr", "gov"):
                    pid = int(parts[2])
                    send_json(sock, {"type": "adv_action", "action": "tamper", "field": parts[1], "pkt_id": pid})
                    with self.lock:
                        if pid in self.queue:
                            self.queue.remove(pid)
                elif cmd == "replay" and len(parts) == 2:
                    send_json(sock, {"type": "adv_action", "action": "replay", "pkt_id": int(parts[1])})
                elif cmd == "wrong" and len(parts) == 2:
                    send_json(sock, {"type": "adv_action", "action": "wrong_recipient", "pkt_id": int(parts[1])})
                elif cmd == "dos" and len(parts) >= 2:
                    fake_n = int(parts[2]) if len(parts) >= 3 else 9999
                    send_json(sock, {"type": "adv_action", "action": "dos", "pkt_id": int(parts[1]), "n": fake_n})
                elif cmd == "fakecert" and len(parts) == 2 and parts[1] in ("alice", "bob"):
                    send_json(sock, {"type": "adv_action", "action": "fake_cert", "target": parts[1]})
                elif cmd == "steal_gov":
                    send_json(sock, {"type": "adv_action", "action": "request_gov_leak"})
                elif cmd == "decrypt" and len(parts) == 2:
                    self._decrypt_cmd(parts[1])
                else:
                    self._p(f"{YELLOW}Unknown or invalid command. Type 'help'.{RESET}")
        except ValueError as exc:
            self._p(f"{RED}Invalid argument: {exc}{RESET}")
        finally:
            self.running = False
            try:
                sock.close()
            except OSError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Double Ratchet Adversary CLI")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    AdversaryCLI(args.host, args.port).run()


if __name__ == "__main__":
    main()
