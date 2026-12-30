"""Network Relay, Certificate Authority (CA), and role-based broker.

Runs as the central untrusted wire + CA for the 4-actor Double Ratchet demo:
  - alice       : gets CA pub, Gov pub, signed certificates (NO private keys)
  - bob         : gets CA pub, Gov pub, signed certificates (NO private keys)
  - adversary   : MITM wire access (intercept/drop/tamper/replay/dos/fake cert)
  - government  : gets Gov private key (legal escrow decryption)
"""

from __future__ import annotations

import argparse
import copy
import socket
import threading
import time
from typing import Any

from common import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    JsonLineReader,
    b64d,
    b64e,
    decode_cert,
    encode_cert,
    send_json,
)
from src.lib import generate_ecdsa, generate_eg, sign_with_ecdsa


class Broker:
    def __init__(self, host: str, port: int, log_file: str | None = None) -> None:
        self.host = host
        self.port = port
        self.log_file = log_file

        # Authority & Government keys
        self.ca_keys = generate_ecdsa()
        self.gov_keys = generate_eg()

        self.lock = threading.RLock()
        self.clients: dict[str, socket.socket] = {}
        self.certs: dict[str, tuple[dict[str, Any], bytes]] = {}  # username -> (raw_cert, sig)

        # Wire state
        self.mode = "auto"  # "auto" (passthrough) or "intercept" (hold for adversary)
        self.next_pkt_id = 1
        self.history: dict[int, dict[str, Any]] = {}  # pkt_id -> full wire packet
        self.queue: list[int] = []  # pkt_ids held by adversary
        self.gov_leaked = False

        self.running = True
        self.server_sock: socket.socket | None = None

    def _log(self, text: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {text}"
        if self.log_file:
            try:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass
        else:
            print(line, flush=True)

    def _safe_send(self, role: str, payload: dict[str, Any]) -> None:
        with self.lock:
            sock = self.clients.get(role)
        if sock is None:
            return
        try:
            send_json(sock, payload)
        except OSError:
            pass

    def _broadcast_event(self, text: str) -> None:
        for role in ("alice", "bob", "adversary", "government"):
            self._safe_send(role, {"type": "event", "text": text})

    def _deliver_packet(self, pkt: dict[str, Any], target_override: str | None = None) -> None:
        target = target_override or pkt["to"]
        payload = {
            "type": "message",
            "pkt_id": pkt["pkt_id"],
            "from": pkt["from"],
            "to": pkt["to"],
            "header": pkt["header"],
            "ciphertext": pkt["ciphertext"],
            "tag": pkt.get("tag", "normal"),
        }
        self._safe_send(target, payload)

    def _handle_register(self, role: str, sock: socket.socket, msg: dict[str, Any]) -> None:
        with self.lock:
            self.clients[role] = sock

        welcome: dict[str, Any] = {
            "type": "welcome",
            "role": role,
            "ca_public_key": b64e(self.ca_keys["public"]),
            "gov_public_key": b64e(self.gov_keys["public"]),
            "mode": self.mode,
        }
        if role == "government":
            welcome["gov_private_key"] = b64e(self.gov_keys["private"])
        elif role == "adversary" and self.gov_leaked:
            welcome["gov_private_key"] = b64e(self.gov_keys["private"])

        send_json(sock, welcome)
        self._log(f"Registered role={role}")

        # Push existing certificates to newly joined alice/bob
        if role in ("alice", "bob"):
            with self.lock:
                existing = list(self.certs.items())
            for username, (cert_raw, sig) in existing:
                if username != role:
                    send_json(
                        sock,
                        {
                            "type": "cert",
                            "username": username,
                            "certificate": cert_raw,
                            "signature": b64e(sig),
                        },
                    )
        # If government reconnects or joins late, send history summary
        if role == "government":
            with self.lock:
                hist = [self.history[k] for k in sorted(self.history)]
            for pkt in hist:
                send_json(sock, {"type": "wire_tap", "packet": pkt})
        if role == "adversary":
            with self.lock:
                hist = [self.history[k] for k in sorted(self.history)]
                queued = list(self.queue)
            for pkt in hist:
                send_json(
                    sock,
                    {
                        "type": "wire_tap",
                        "packet": pkt,
                        "queued": pkt["pkt_id"] in queued,
                    },
                )

    def _handle_publish_cert(self, role: str, msg: dict[str, Any]) -> None:
        cert_raw = msg["certificate"]
        cert_obj = decode_cert(cert_raw)
        username = cert_obj["username"]
        sig = sign_with_ecdsa(self.ca_keys["private"], str(cert_obj))
        with self.lock:
            self.certs[username] = (encode_cert(cert_obj), sig)
            peers = [r for r in ("alice", "bob") if r != username]
        self._log(f"CA signed certificate for '{username}'")
        for peer in peers:
            self._safe_send(
                peer,
                {
                    "type": "cert",
                    "username": username,
                    "certificate": cert_raw,
                    "signature": b64e(sig),
                },
            )
        self._safe_send(
            "adversary",
            {
                "type": "event",
                "text": f"CA signed & distributed cert for '{username}'",
            },
        )

    def _handle_send_message(self, role: str, msg: dict[str, Any]) -> None:
        with self.lock:
            pkt_id = self.next_pkt_id
            self.next_pkt_id += 1
            pkt = {
                "pkt_id": pkt_id,
                "from": role,
                "to": msg["to"],
                "header": msg["header"],
                "ciphertext": msg["ciphertext"],
                "status": "queued" if self.mode == "intercept" else "forwarded",
                "tag": "normal",
            }
            self.history[pkt_id] = pkt
            is_intercept = self.mode == "intercept"
            if is_intercept:
                self.queue.append(pkt_id)

        self._log(f"Wire pkt #{pkt_id}: {role} -> {msg['to']} (n={msg['header']['n']}, pn={msg['header']['pn']}, mode={self.mode})")

        # Government always taps the wire (lawful intercept metadata + encrypted escrow)
        self._safe_send("government", {"type": "wire_tap", "packet": pkt})
        # Adversary always sees the encrypted wire packet
        self._safe_send(
            "adversary",
            {"type": "wire_tap", "packet": pkt, "queued": is_intercept},
        )

        if not is_intercept:
            self._deliver_packet(pkt)

    def _flip_b64_byte(self, b64_str: str) -> str:
        raw = bytearray(b64d(b64_str))
        if not raw:
            raw.append(0xFF)
        else:
            raw[0] ^= 0xFF
        return b64e(bytes(raw))

    def _handle_adv_action(self, msg: dict[str, Any]) -> None:
        action = msg.get("action")

        if action == "set_mode":
            new_mode = msg.get("mode", "auto")
            if new_mode not in ("auto", "intercept"):
                return
            with self.lock:
                self.mode = new_mode
            self._safe_send("adversary", {"type": "event", "text": f"Wire mode -> {new_mode}"})
            self._broadcast_event(f"[WIRE] Mode set to '{new_mode}' by adversary")
            self._log(f"Mode changed to {new_mode}")
            return

        if action == "fwd":
            pkt_ids = msg.get("pkt_ids")
            with self.lock:
                targets = list(self.queue) if pkt_ids == "all" else [int(i) for i in pkt_ids]
                to_send = []
                for pid in targets:
                    if pid in self.history:
                        if pid in self.queue:
                            self.queue.remove(pid)
                        self.history[pid]["status"] = "forwarded"
                        to_send.append(copy.deepcopy(self.history[pid]))
            for pkt in to_send:
                self._deliver_packet(pkt)
                self._safe_send("adversary", {"type": "event", "text": f"Forwarded pkt #{pkt['pkt_id']} -> {pkt['to']}"})
            return

        if action == "drop":
            pid = int(msg["pkt_id"])
            with self.lock:
                if pid in self.queue:
                    self.queue.remove(pid)
                if pid in self.history:
                    self.history[pid]["status"] = "dropped"
            self._safe_send("adversary", {"type": "event", "text": f"Dropped pkt #{pid} (lost message)"})
            self._log(f"Adversary dropped pkt #{pid}")
            return

        if action == "tamper":
            pid = int(msg["pkt_id"])
            field = msg.get("field", "ct")
            with self.lock:
                orig = self.history.get(pid)
                if not orig:
                    self._safe_send("adversary", {"type": "event", "text": f"Packet #{pid} not found"})
                    return
                pkt = copy.deepcopy(orig)
                if pid in self.queue:
                    self.queue.remove(pid)
                orig["status"] = f"tampered({field})"

            if field == "ct":
                pkt["ciphertext"][0] = self._flip_b64_byte(pkt["ciphertext"][0])
                pkt["tag"] = "tampered-ciphertext"
            elif field == "hdr":
                pkt["header"]["n"] = int(pkt["header"]["n"]) + 1
                pkt["tag"] = "tampered-header"
            elif field == "gov":
                pkt["header"]["c_gov"][0] = self._flip_b64_byte(pkt["header"]["c_gov"][0])
                pkt["tag"] = "tampered-c_gov"
            else:
                pkt["ciphertext"][1] = self._flip_b64_byte(pkt["ciphertext"][1])
                pkt["tag"] = "tampered-tag"

            self._deliver_packet(pkt)
            self._safe_send("government", {"type": "wire_tap", "packet": pkt})
            self._safe_send("adversary", {"type": "event", "text": f"Sent tampered({field}) pkt #{pid} -> {pkt['to']}"})
            self._log(f"Adversary tampered({field}) pkt #{pid}")
            return

        if action == "replay":
            pid = int(msg["pkt_id"])
            with self.lock:
                orig = self.history.get(pid)
                if not orig:
                    self._safe_send("adversary", {"type": "event", "text": f"Packet #{pid} not found"})
                    return
                pkt = copy.deepcopy(orig)
            pkt["tag"] = "replay"
            self._deliver_packet(pkt)
            self._safe_send("adversary", {"type": "event", "text": f"Replayed pkt #{pid} -> {pkt['to']}"})
            self._log(f"Adversary replayed pkt #{pid}")
            return

        if action == "wrong_recipient":
            pid = int(msg["pkt_id"])
            with self.lock:
                orig = self.history.get(pid)
                if not orig:
                    self._safe_send("adversary", {"type": "event", "text": f"Packet #{pid} not found"})
                    return
                pkt = copy.deepcopy(orig)
            # Deliver Alice->Bob message back to Alice claiming it's from Bob
            # (or Bob->Alice back to Bob claiming it's from Alice).
            wrong_target = pkt["from"]
            pkt["from"] = pkt["to"]
            pkt["tag"] = "wrong-recipient"
            self._deliver_packet(pkt, target_override=wrong_target)
            self._safe_send(
                "adversary",
                {"type": "event", "text": f"Redirected pkt #{pid} to wrong recipient '{wrong_target}'"},
            )
            self._log(f"Adversary redirected pkt #{pid} to {wrong_target}")
            return

        if action == "dos":
            pid = int(msg["pkt_id"])
            fake_n = int(msg.get("n", 9999))
            with self.lock:
                orig = self.history.get(pid)
                if not orig:
                    self._safe_send("adversary", {"type": "event", "text": f"Packet #{pid} not found"})
                    return
                pkt = copy.deepcopy(orig)
            pkt["header"]["n"] = fake_n
            pkt["tag"] = f"dos(n={fake_n})"
            self._deliver_packet(pkt)
            self._safe_send("adversary", {"type": "event", "text": f"Sent DoS pkt based on #{pid} with n={fake_n} -> {pkt['to']}"})
            self._log(f"Adversary sent DoS pkt based on #{pid} with n={fake_n}")
            return

        if action == "fake_cert":
            target = msg.get("target", "bob")
            spoofed = "alice" if target == "bob" else "bob"
            fake_key = generate_eg()["public"]
            fake_cert = {"username": spoofed, "public_key": fake_key}
            # Sign a different message so verify_with_ecdsa fails!
            bad_sig = sign_with_ecdsa(self.ca_keys["private"], "forged_certificate")
            self._safe_send(
                target,
                {
                    "type": "cert",
                    "username": spoofed,
                    "certificate": encode_cert(fake_cert),
                    "signature": b64e(bad_sig),
                    "forged": True,
                },
            )
            self._safe_send(
                "adversary",
                {"type": "event", "text": f"Injected forged cert for '{spoofed}' -> {target}"},
            )
            self._log(f"Adversary injected forged cert for {spoofed} -> {target}")
            return

        if action == "request_gov_leak":
            self._trigger_gov_leak("adversary requested leak simulation")
            return

    def _trigger_gov_leak(self, reason: str) -> None:
        with self.lock:
            self.gov_leaked = True
        self._safe_send(
            "adversary",
            {
                "type": "gov_key_leaked",
                "gov_private_key": b64e(self.gov_keys["private"]),
            },
        )
        self._broadcast_event(f"[ALERT] Government private key d_G leaked! ({reason})")
        self._log(f"Government key d_G leaked: {reason}")

    def _handle_client(self, sock: socket.socket, addr: tuple[str, int]) -> None:
        reader = JsonLineReader(sock)
        role = None
        try:
            while self.running:
                msg = reader.recv()
                if msg is None:
                    break
                mtype = msg.get("type")
                if mtype == "register":
                    role = msg["role"]
                    self._handle_register(role, sock, msg)
                elif mtype == "publish_cert" and role in ("alice", "bob"):
                    self._handle_publish_cert(role, msg)
                elif mtype == "send_message" and role in ("alice", "bob"):
                    self._handle_send_message(role, msg)
                elif mtype == "adv_action" and role == "adversary":
                    self._handle_adv_action(msg)
                elif mtype == "gov_leak" and role == "government":
                    self._trigger_gov_leak("government simulated key compromise")
                elif mtype == "shutdown":
                    self.running = False
                    break
        except (OSError, ValueError, KeyError) as exc:
            self._log(f"Client error (role={role}, addr={addr}): {exc}")
        finally:
            if role:
                with self.lock:
                    if self.clients.get(role) is sock:
                        self.clients.pop(role, None)
            try:
                sock.close()
            except OSError:
                pass
            self._log(f"Disconnected role={role}")

    def serve(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(16)
        srv.settimeout(0.5)
        self.server_sock = srv
        self._log(f"Broker listening on {self.host}:{self.port}")
        try:
            while self.running:
                try:
                    client_sock, addr = srv.accept()
                except socket.timeout:
                    continue
                t = threading.Thread(target=self._handle_client, args=(client_sock, addr), daemon=True)
                t.start()
        finally:
            try:
                srv.close()
            except OSError:
                pass
            self._log("Broker stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Double Ratchet Demo Broker")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--log-file", default=None)
    args = parser.parse_args()
    broker = Broker(args.host, args.port, args.log_file)
    try:
        broker.serve()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
