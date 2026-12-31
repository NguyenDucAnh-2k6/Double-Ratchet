"""Interactive terminal client for Alice and Bob.

Uses the real MessengerClient from src/messenger.py without modifying it.
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
from typing import Any

from common import (
    BOLD,
    CYAN,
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
    decode_cert,
    decode_ciphertext,
    decode_header,
    encode_cert,
    encode_ciphertext,
    encode_header,
    send_json,
    short_hex,
)
from src.messenger import MessengerClient


class ChatAgent:
    def __init__(self, role: str, host: str, port: int) -> None:
        self.role = role
        self.peer = "bob" if role == "alice" else "alice"
        self.host = host
        self.port = port
        self.color = GREEN if role == "alice" else CYAN
        self.client: MessengerClient | None = None
        self.sock: socket.socket | None = None
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self.peer_cert_ready = False
        self.verbose = True
        self.last_gov: dict[str, Any] | None = None
        self.running = True

    def _p(self, msg: str) -> None:
        print(msg, flush=True)

    def _print_banner(self) -> None:
        self._p(f"{BOLD}{self.color}╔══════════════════════════════════════════════╗{RESET}")
        self._p(f"{BOLD}{self.color}║  {self.role.upper():<6} — Double Ratchet Chat Client        ║{RESET}")
        self._p(f"{BOLD}{self.color}║  Peer: {self.peer:<6} | Priv: CA_pub + Gov_pub only  ║{RESET}")
        self._p(f"{BOLD}{self.color}╚══════════════════════════════════════════════╝{RESET}")
        self._p(f"{DIM}Type a message to send, or /burst <n>, /state, /verbose on|off, /help, /quit{RESET}\n")

    def _print_help(self) -> None:
        self._p(f"{BOLD}Commands:{RESET}")
        self._p("  <text>            Send encrypted message to " + self.peer)
        self._p("  /burst <n>        Send n consecutive messages (symmetric ratchet chain)")
        self._p("  /state            Inspect internal Double Ratchet state (rk, CK, DH, MKSKIPPED, gov)")
        self._p("  /verbose on|off   Auto-print rk, CKs, CKr, DH & gov escrow on every message (default: on)")
        self._p("  /help             Show this help")
        self._p("  /quit             Exit")

    def _snapshot_state(self) -> dict[str, Any] | None:
        if self.client is None:
            return None
        st = self.client.conns.get(self.peer)
        if st is None:
            return None
        return {
            "rk": st["rk"],
            "CKs": st["CKs"],
            "CKr": st["CKr"],
            "DHs": st["DHs"]["public"] if st["DHs"] else None,
            "DHr": st["DHr"],
            "Ns": st["Ns"],
            "Nr": st["Nr"],
            "PN": st["PN"],
            "skipped": len(st["MKSKIPPED"]),
        }

    def _fmt_field(self, label: str, before: bytes | None, after: bytes | None, n: int = 4) -> str:
        changed = before != after
        val = short_hex(after, n)
        if changed:
            return f"{label}={YELLOW}{val}*{RESET}"
        return f"{label}={val}"

    def _print_step_trace(
        self,
        before: dict[str, Any] | None,
        after: dict[str, Any] | None,
        header: dict[str, Any],
    ) -> None:
        if not self.verbose or after is None:
            return
        b = before or {
            "rk": None,
            "CKs": None,
            "CKr": None,
            "DHs": None,
            "DHr": None,
        }
        dh_changed = before is None or b["DHs"] != after["DHs"] or b["DHr"] != after["DHr"]
        rk_tag = f" {MAGENTA}[DH-RATCHET]{RESET}" if (before is not None and b["rk"] != after["rk"]) else ""
        if before is None:
            rk_tag = f" {MAGENTA}[INIT]{RESET}"
        self._p(
            f"{DIM}  ├─ state:{RESET} "
            f"{self._fmt_field('rk', b['rk'], after['rk'])}  "
            f"{self._fmt_field('CKs', b['CKs'], after['CKs'])}  "
            f"{self._fmt_field('CKr', b['CKr'], after['CKr'])}  "
            f"Ns={after['Ns']} Nr={after['Nr']} PN={after['PN']} skip={after['skipped']}{rk_tag}"
        )
        if dh_changed:
            self._p(
                f"{DIM}  ├─ dh   :{RESET} "
                f"{self._fmt_field('DHs.pub', b['DHs'], after['DHs'])}  "
                f"{self._fmt_field('DHr', b['DHr'], after['DHr'])}"
            )
        self._p(
            f"{DIM}  └─ gov  :{RESET} "
            f"v_gov={short_hex(header['v_gov'], 4)}  "
            f"iv_gov={short_hex(header['iv_gov'], 4)}  "
            f"c_gov={short_hex(header['c_gov'][0], 4)}"
        )

    def _print_state(self) -> None:
        with self.lock:
            if self.client is None:
                self._p(f"{YELLOW}Client not initialized.{RESET}")
                return
            st = self.client.conns.get(self.peer)
            self._p(f"{BOLD}{self.color}--- Ratchet State ({self.role} <-> {self.peer}) ---{RESET}")
            self._p(f"  Known certs : {list(self.client.certs.keys())}")
            if st is None:
                self._p(f"  Session     : not initialized yet (send or receive first msg)")
                return
            self._p(f"  Ns={st['Ns']}  Nr={st['Nr']}  PN={st['PN']}  MKSKIPPED={len(st['MKSKIPPED'])}")
            self._p(f"  rk          : {short_hex(st['rk'])}")
            self._p(f"  CKs         : {short_hex(st['CKs'])}")
            self._p(f"  CKr         : {short_hex(st['CKr'])}")
            self._p(f"  DHs.pub     : {short_hex(st['DHs']['public'] if st['DHs'] else None)}")
            self._p(f"  DHr         : {short_hex(st['DHr'])}")
            if st["MKSKIPPED"]:
                skipped_ns = sorted({k[1] for k in st["MKSKIPPED"].keys()})
                self._p(f"  Skipped n   : {skipped_ns}")
            self._p(f"  gov_pub     : {short_hex(self.client.gov_public_key)}")
            if self.last_gov is not None:
                self._p(
                    f"  last escrow : v_gov={short_hex(self.last_gov['v_gov'])}  "
                    f"iv_gov={short_hex(self.last_gov['iv_gov'])}  "
                    f"c_gov={short_hex(self.last_gov['c_gov'][0])}"
                )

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
                    ca_pub = b64d(msg["ca_public_key"])
                    gov_pub = b64d(msg["gov_public_key"])
                    with self.lock:
                        self.client = MessengerClient(ca_pub, gov_pub)
                        cert = self.client.generate_certificate(self.role)
                    send_json(
                        self.sock,
                        {"type": "publish_cert", "certificate": encode_cert(cert)},
                    )
                    self._p(f"{DIM}[CA] Generated certificate & registered as '{self.role}'.{RESET}")
                    self.ready.set()

                elif mtype == "cert":
                    username = msg["username"]
                    cert = decode_cert(msg["certificate"])
                    sig = b64d(msg["signature"])
                    forged = msg.get("forged", False)
                    try:
                        with self.lock:
                            assert self.client is not None
                            self.client.receive_certificate(cert, sig)
                        self.peer_cert_ready = True
                        self._p(f"{GREEN}[CA] Verified & stored certificate for '{username}'.{RESET}")
                    except Exception as exc:
                        tag = " (FORGED CERT)" if forged else ""
                        self._p(f"{RED}[DEFENSE] Rejected certificate for '{username}'{tag}: {exc}{RESET}")

                elif mtype == "message":
                    pkt_id = msg["pkt_id"]
                    sender = msg["from"]
                    header = decode_header(msg["header"])
                    ct = decode_ciphertext(msg["ciphertext"])
                    tag = msg.get("tag", "normal")
                    tag_info = f" [{tag}]" if tag != "normal" else ""
                    try:
                        with self.lock:
                            assert self.client is not None
                            before = self._snapshot_state()
                            pt = self.client.receive_message(sender, (header, ct))
                            after = self._snapshot_state()
                            self.last_gov = {
                                "v_gov": header["v_gov"],
                                "iv_gov": header["iv_gov"],
                                "c_gov": header["c_gov"],
                            }
                        self._p(
                            f"{BOLD}{GREEN}[RECV #{pkt_id}] {sender} (n={header['n']}, pn={header['pn']}){tag_info}:{RESET} {pt}"
                        )
                        self._print_step_trace(before, after, header)
                    except Exception as exc:
                        with self.lock:
                            unchanged = self._snapshot_state()
                        self._p(
                            f"{BOLD}{RED}[BLOCKED #{pkt_id}] from {sender} (n={header['n']}, pn={header['pn']}){tag_info}: "
                            f"{type(exc).__name__}: {exc}{RESET}"
                        )
                        self._p(f"{DIM}  -> Atomic state preserved; next valid message will still decrypt.{RESET}")
                        if self.verbose and unchanged is not None:
                            self._p(
                                f"{DIM}  └─ state unchanged:{RESET} "
                                f"rk={short_hex(unchanged['rk'], 4)}  "
                                f"CKr={short_hex(unchanged['CKr'], 4)}  "
                                f"Nr={unchanged['Nr']} skip={unchanged['skipped']}"
                            )

                elif mtype == "event":
                    self._p(f"{MAGENTA}[NET] {msg['text']}{RESET}")
        except OSError:
            self.running = False

    def _send_text(self, text: str) -> None:
        with self.lock:
            if self.client is None:
                self._p(f"{YELLOW}[SYS] Not ready yet.{RESET}")
                return
            if self.peer not in self.client.certs:
                self._p(f"{YELLOW}[SYS] Waiting for {self.peer}'s CA-signed certificate...{RESET}")
                return
            try:
                before = self._snapshot_state()
                header, ct = self.client.send_message(self.peer, text)
                after = self._snapshot_state()
                self.last_gov = {
                    "v_gov": header["v_gov"],
                    "iv_gov": header["iv_gov"],
                    "c_gov": header["c_gov"],
                }
            except Exception as exc:
                self._p(f"{RED}[ERR] send_message failed: {exc}{RESET}")
                return
        send_json(
            self.sock,
            {
                "type": "send_message",
                "to": self.peer,
                "header": encode_header(header),
                "ciphertext": encode_ciphertext(ct),
            },
        )
        self._p(
            f"{self.color}[SENT -> {self.peer}] (n={header['n']}, pn={header['pn']}, dh={short_hex(header['dh'], 4)}):{RESET} {text}"
        )
        self._print_step_trace(before, after, header)

    def run(self) -> None:
        self._print_banner()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.host, self.port))
        self.sock = sock
        reader = JsonLineReader(sock)
        t = threading.Thread(target=self._recv_loop, args=(reader,), daemon=True)
        t.start()
        send_json(sock, {"type": "register", "role": self.role})
        self.ready.wait(timeout=5.0)

        try:
            while self.running:
                try:
                    line = input(f"{self.color}{self.role}>{RESET} ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not line:
                    continue
                if line == "/quit":
                    break
                if line == "/help":
                    self._print_help()
                    continue
                if line == "/state":
                    self._print_state()
                    continue
                if line.startswith("/verbose"):
                    parts = line.split()
                    if len(parts) == 2 and parts[1].lower() in ("on", "off"):
                        self.verbose = parts[1].lower() == "on"
                        self._p(f"{DIM}[SYS] Verbose state trace -> {'ON' if self.verbose else 'OFF'}{RESET}")
                    else:
                        self._p(f"{YELLOW}Usage: /verbose on|off (currently {'ON' if self.verbose else 'OFF'}){RESET}")
                    continue
                if line.startswith("/burst"):
                    parts = line.split()
                    count = 3
                    if len(parts) >= 2:
                        try:
                            count = max(1, min(20, int(parts[1])))
                        except ValueError:
                            self._p(f"{YELLOW}Usage: /burst <1..20>{RESET}")
                            continue
                    for i in range(1, count + 1):
                        self._send_text(f"Burst msg {i}/{count} from {self.role}")
                        time.sleep(0.05)
                    continue
                self._send_text(line)
        finally:
            self.running = False
            try:
                sock.close()
            except OSError:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Double Ratchet Alice/Bob CLI")
    parser.add_argument("--role", choices=["alice", "bob"], required=True)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    ChatAgent(args.role, args.host, args.port).run()


if __name__ == "__main__":
    main()
