###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self.eg_key_pair = None


    @staticmethod
    def _kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
        """Derive the next root key and chain key from a DH output."""
        return hkdf(dh_out, rk, "ratchet")


    @staticmethod
    def _kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
        """Derive the next chain key and a one-time AES message key."""
        ck_next = hmac_to_hmac_key(ck, "ck")
        mk = hmac_to_aes_key(ck, "mk")
        return ck_next, mk


    def _init_sender_session(self, name: str) -> dict:
        """Initialize a Double Ratchet session when sending the first message."""
        if self.eg_key_pair is None:
            raise ValueError("Certificate has not been generated yet.")
        if name not in self.certs:
            raise ValueError(f"Unknown recipient certificate: {name}")
        their_cert_pub = self.certs[name]["public_key"]
        rk0 = compute_dh(self.eg_key_pair["private"], their_cert_pub)
        dhs = generate_eg()
        rk, cks = self._kdf_rk(rk0, compute_dh(dhs["private"], their_cert_pub))
        return {
            "DHs": dhs,
            "DHr": their_cert_pub,
            "rk": rk,
            "CKs": cks,
            "CKr": None,
        }


    def _init_receiver_session(self, name: str) -> dict:
        """Initialize a Double Ratchet session when receiving the first message."""
        if self.eg_key_pair is None:
            raise ValueError("Certificate has not been generated yet.")
        if name not in self.certs:
            raise ValueError(f"Unknown sender certificate: {name}")
        their_cert_pub = self.certs[name]["public_key"]
        rk0 = compute_dh(self.eg_key_pair["private"], their_cert_pub)
        return {
            "DHs": self.eg_key_pair,
            "DHr": None,
            "rk": rk0,
            "CKs": None,
            "CKr": None,
        }


    def _dh_ratchet(self, state: dict, remote_dh: bytes) -> dict:
        """Advance both receiving and sending chains on a new remote DH key."""
        rk, ckr = self._kdf_rk(state["rk"], compute_dh(state["DHs"]["private"], remote_dh))
        dhs = generate_eg()
        rk, cks = self._kdf_rk(rk, compute_dh(dhs["private"], remote_dh))
        return {
            "DHs": dhs,
            "DHr": remote_dh,
            "rk": rk,
            "CKs": cks,
            "CKr": ckr,
        }


    def _encrypt_gov_key(self, mk: bytes) -> tuple[bytes, tuple[bytes, bytes], bytes]:
        """Encrypt a message key under a fresh DH key for government access."""
        gov_ephemeral = generate_eg()
        shared_gov = compute_dh(gov_ephemeral["private"], self.gov_public_key)
        gov_aes_key = hmac_to_aes_key(shared_gov, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
        return gov_ephemeral["public"], c_gov, iv_gov


    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        self.eg_key_pair = generate_eg()
        certificate = {
            "username": username,
            "public_key": self.eg_key_pair["public"],
        }
        return certificate


    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        self.certs[certificate["username"]] = certificate


    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.conns:
            self.conns[name] = self._init_sender_session(name)
        state = self.conns[name]

        state["CKs"], mk = self._kdf_ck(state["CKs"])
        receiver_iv = gen_random_salt()
        v_gov, c_gov, iv_gov = self._encrypt_gov_key(mk)
        header = {
            "dh": state["DHs"]["public"],
            "receiver_iv": receiver_iv,
            "v_gov": v_gov,
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }
        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message
        required_fields = ("dh", "receiver_iv", "v_gov", "c_gov", "iv_gov")
        if not isinstance(header, dict) or any(field not in header for field in required_fields):
            raise ValueError("Invalid message header.")

        state = dict(self.conns[name]) if name in self.conns else self._init_receiver_session(name)

        if header["dh"] != state["DHr"]:
            state = self._dh_ratchet(state, header["dh"])

        if state["CKr"] is None:
            raise ValueError("Receiving chain key is not initialized.")

        state["CKr"], mk = self._kdf_ck(state["CKr"])
        plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))
        self.conns[name] = state
        return plaintext
