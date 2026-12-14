import time
import hmac
import hashlib
import struct

# ============================================================================
# Cryptographic Keys (Must match Arduino UNO R3 VCU firmware)
# ============================================================================
SECOC_PSK = b"V2X_SHIELD_KEY01"
AES_KEY   = b"MOTOR_AES_KEY128"  # 16 bytes, matches firmware

REQUIRED_ECUS = {100, 200, 300, 400}
CAN_RX_IDS = REQUIRED_ECUS | {500}
CAN_TX_IDS = {600, 700}
POVC_TIMEOUT_SEC = 1.2

# ============================================================================
# Pure-Python Standard FIPS-197 AES-128 Block Encrypt (Zero External Packages)
# ============================================================================
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _expand_aes128_key(key: bytes) -> list[int]:
    rk = list(key)
    for i in range(4, 44):
        t = rk[(i - 1) * 4 : i * 4]
        if i % 4 == 0:
            t = [
                _SBOX[t[1]] ^ _RCON[(i // 4) - 1],
                _SBOX[t[2]],
                _SBOX[t[3]],
                _SBOX[t[0]],
            ]
        for j in range(4):
            rk.append(rk[(i - 4) * 4 + j] ^ t[j])
    return rk


_ROUND_KEYS = _expand_aes128_key(AES_KEY)


def _aes128_encrypt_block(block16: bytes) -> bytes:
    s = [b ^ _ROUND_KEYS[i] for i, b in enumerate(block16)]
    for rnd in range(1, 11):
        s = [_SBOX[b] for b in s]
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[10] = s[10], s[2]
        s[6], s[14] = s[14], s[6]
        s[15], s[11], s[7], s[3] = s[11], s[7], s[3], s[15]
        if rnd < 10:
            for c in range(4):
                idx = c * 4
                a0, a1, a2, a3 = s[idx], s[idx + 1], s[idx + 2], s[idx + 3]
                tm = a0 ^ a1 ^ a2 ^ a3
                s[idx]     ^= tm ^ _xtime(a0 ^ a1)
                s[idx + 1] ^= tm ^ _xtime(a1 ^ a2)
                s[idx + 2] ^= tm ^ _xtime(a2 ^ a3)
                s[idx + 3] ^= tm ^ _xtime(a3 ^ a0)
        off = rnd * 16
        s = [s[i] ^ _ROUND_KEYS[off + i] for i in range(16)]
    return bytes(s)


class CANSecurityEngine:
    """Handles AUTOSAR SecOC verification, AES-128-CTR decryption, and PoVC state."""

    def __init__(self):
        self.last_fv = {}
        self.tx_fv = {}
        self.ecu_last_seen = {}
        self.ecu_records = {
            100: {"signature_verified": False, "decrypted": False, "status": "NO_DATA", "values": {}},
            200: {"signature_verified": False, "decrypted": False, "status": "NO_DATA", "values": {}},
            300: {"signature_verified": False, "decrypted": False, "status": "NO_DATA", "values": {}},
            500: {"signature_verified": False, "decrypted": False, "status": "NO_DATA", "values": {}},
            400: {"signature_verified": False, "decrypted": False, "status": "NO_DATA", "values": {}},
        }

    @staticmethod
    def decrypt_motor_100(ciphertext_4b: bytes, fv: int) -> bytes:
        iv = (100).to_bytes(2, "big") + bytes([fv]) + b"\x00" * 13
        keystream = _aes128_encrypt_block(iv)
        return bytes(c ^ k for c, k in zip(ciphertext_4b, keystream[:4]))

    def process_rpc_frame(self, raw_rpc: str):
        """
        Parses STM32 RPC string ('ID,EXT,DLC,HEXDATA'), verifies signature,
        decrypts ID 100, and returns a structured status dict for that CAN ID.
        """
        if not raw_rpc or raw_rpc == "NONE":
            return None

        parts = raw_rpc.strip().split(",")
        if len(parts) != 4:
            return None

        try:
            can_id, ext, dlc = map(int, parts[:3])
            raw_bytes = bytes.fromhex(parts[3])
        except ValueError:
            return None

        if ext != 0 or can_id not in CAN_RX_IDS:
            return None

        now = time.monotonic()

        if dlc != 8 or len(raw_bytes) != 8:
            rec = {
                "can_id": can_id,
                "signature_verified": False,
                "decrypted": False,
                "status": f"INVALID_DLC ({dlc})",
                "values": {},
            }
            self.ecu_records[can_id] = rec
            return rec

        payload = raw_bytes[0:4]
        fv = raw_bytes[4]
        rx_mac = raw_bytes[5:8]

        # 1. Check for stripped SecOC signature (Tamper / Unsecured mode)
        if fv == 0 and rx_mac == b"\x00\x00\x00":
            rec = {
                "can_id": can_id,
                "signature_verified": False,
                "decrypted": False,
                "status": "UNSIGNED_FRAME (SECURITY_OFF)",
                "values": {},
            }
            self.ecu_records[can_id] = rec
            return rec

        # 2. Anti-Replay Freshness Counter Check
        if can_id in self.last_fv:
            delta = (fv - self.last_fv[can_id]) & 0xFF
            if delta == 0 or delta > 50:
                rec = {
                    "can_id": can_id,
                    "signature_verified": False,
                    "decrypted": False,
                    "status": f"REPLAY_DETECTED (fv={fv})",
                    "values": {},
                }
                self.ecu_records[can_id] = rec
                return rec

        # 3. Verify AUTOSAR SecOC 24-bit Truncated HMAC-SHA256
        auth_input = can_id.to_bytes(2, "big") + payload + bytes([fv])
        expected_mac = hmac.new(SECOC_PSK, auth_input, hashlib.sha256).digest()[:3]

        if not hmac.compare_digest(rx_mac, expected_mac):
            rec = {
                "can_id": can_id,
                "signature_verified": False,
                "decrypted": False,
                "status": "MAC_MISMATCH (SPOOFED)",
                "values": {},
            }
            self.ecu_records[can_id] = rec
            return rec

        if can_id == 500 and (payload[0] not in (0, 1) or payload[1:] != bytes(3)):
            rec = {"can_id": can_id, "signature_verified": False, "decrypted": False,
                   "status": "INVALID_HAZARD_PAYLOAD", "values": {}}
            self.ecu_records[can_id] = rec
            return rec

        self.last_fv[can_id] = fv
        self.ecu_last_seen[can_id] = now

        # 4. Decrypt (ID 100) & Decode Signals
        if can_id == 100:
            plain = self.decrypt_motor_100(payload, fv)
            rpm, mtemp_x10 = struct.unpack(">HH", plain)
            rec = {
                "can_id": 100,
                "signature_verified": True,
                "decrypted": True,
                "status": "VERIFIED_AND_DECRYPTED",
                "values": {
                    "rpm": rpm,
                    "motor_temp_c": round(mtemp_x10 / 10.0, 1),
                    "fv": fv,
                },
            }
        elif can_id == 200:
            soc_x100, btemp_x10 = struct.unpack(">HH", payload)
            rec = {
                "can_id": 200,
                "signature_verified": True,
                "decrypted": False,  # Plaintext payload (signed only)
                "status": "VERIFIED_PLAINTEXT",
                "values": {
                    "soc_pct": round(soc_x100 / 100.0, 2),
                    "bat_temp_c": round(btemp_x10 / 10.0, 1),
                    "fv": fv,
                },
            }
        elif can_id == 300:
            brake, _, spd_x100 = struct.unpack(">BBH", payload)
            rec = {
                "can_id": 300,
                "signature_verified": True,
                "decrypted": False,
                "status": "VERIFIED_PLAINTEXT",
                "values": {
                    "brake": brake,
                    "speed_kmh": round(spd_x100 / 100.0, 2),
                    "fv": fv,
                },
            }
        elif can_id == 400:
            b_fault, t_fault, sec_flag, _ = struct.unpack(">BBBB", payload)
            rec = {
                "can_id": 400,
                "signature_verified": True,
                "decrypted": False,
                "status": "VERIFIED_PLAINTEXT",
                "values": {
                    "brake_fault": b_fault,
                    "temp_fault": t_fault,
                    "sec_mode": sec_flag,
                    "fv": fv,
                },
            }

        elif can_id == 500:
            rec = {"can_id": 500, "signature_verified": True, "decrypted": False,
                   "status": "VERIFIED_PLAINTEXT", "values": {"hazard": bool(payload[0]), "fv": fv}}

        self.ecu_records[can_id] = rec
        return rec

    def create_secure_command(self, can_id: int, state: bool) -> str:
        """Encode a standard CAN 600/700 command for STM32 send_can_frame RPC."""
        if can_id not in CAN_TX_IDS or type(state) is not bool:
            raise ValueError("Expected CAN 600/700 and boolean state")
        fv = (self.tx_fv.get(can_id, 0) + 1) & 255
        payload = bytes([int(state), 0, 0, 0, fv])
        mac = hmac.new(SECOC_PSK, can_id.to_bytes(2, "big") + payload, hashlib.sha256).digest()[:3]
        self.tx_fv[can_id] = fv
        return f"{can_id},0,8,{(payload + mac).hex().upper()}"

    def is_fresh(self, can_id: int, timeout: float = POVC_TIMEOUT_SEC) -> bool:
        return bool(self.ecu_records.get(can_id, {}).get("signature_verified")) and time.monotonic() - self.ecu_last_seen.get(can_id, 0) <= timeout

    def get_ecu_state(self, can_id: int) -> dict:
        """Returns the latest values, signature status, and decryption status for a specific ID."""
        return self.ecu_records.get(can_id, {})

    def get_all_states(self) -> dict:
        """Returns the latest status dictionary across all received CAN IDs."""
        return self.ecu_records

    def check_povc(self) -> tuple[bool, str]:
        """Proof of Vehicle Coherence across all 4 ECUs."""
        now = time.monotonic()
        missing_or_unverified = [
            ecu for ecu in sorted(REQUIRED_ECUS)
            if not self.ecu_records[ecu]["signature_verified"]
            or (now - self.ecu_last_seen.get(ecu, 0)) > POVC_TIMEOUT_SEC
        ]
        if missing_or_unverified:
            return False, f"INCOHERENT (Unverified/Missing ECUs: {missing_or_unverified})"

        rpm = self.ecu_records[100]["values"]["rpm"]
        spd = self.ecu_records[300]["values"]["speed_kmh"]
        if abs(rpm - (spd * 81.5)) > 600:
            return False, f"INCOHERENT (Physics Mismatch: RPM={rpm} vs Speed={spd} km/h)"

        return True, "COHERENT"