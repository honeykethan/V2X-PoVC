"""Environment-configurable settings for V2X-SHIELD App Lab container."""

from __future__ import annotations

import ipaddress
import json
import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parent
KEYS_DIR = ROOT / "keys"
MAX_PACKET_SIZE = 8192


@dataclass(frozen=True)
class Config:
    device_id: str = "UNO-Q-01"
    broadcast_address: str = "192.168.99.255"
    udp_port: int = 5005
    bridge_host: str = "172.18.0.1"
    bridge_tx_port: int = 5006
    bridge_rx_port: int = 5007
    tx_interval_seconds: float = 0.5
    max_message_age_seconds: float = 5.0
    signing_key_file: Path = KEYS_DIR / "signing.key"
    encryption_key_file: Path = KEYS_DIR / "encryption.key"
    trusted_keys_file: Path = KEYS_DIR / "trusted_senders.json"
    simulation_mode: bool = False
    test_mode: bool = False
    receive_timeout_seconds: float = 0.05
    max_packet_size: int = MAX_PACKET_SIZE

    def __post_init__(self) -> None:
        if not self.device_id or len(self.device_id) > 64:
            raise ValueError("device_id must contain 1 to 64 characters")
        try:
            ipaddress.IPv4Address(self.broadcast_address)
            ipaddress.IPv4Address(self.bridge_host)
        except ipaddress.AddressValueError as exc:
            raise ValueError("IP addresses must be valid IPv4 addresses") from exc
        for p in (self.udp_port, self.bridge_tx_port, self.bridge_rx_port):
            if not 1 <= p <= 65535:
                raise ValueError("UDP ports must be in 1..65535")
        if not math.isfinite(self.tx_interval_seconds) or self.tx_interval_seconds <= 0:
            raise ValueError("tx_interval_seconds must be positive")
        if not math.isfinite(self.max_message_age_seconds) or self.max_message_age_seconds <= 0:
            raise ValueError("max_message_age_seconds must be positive")
        if not math.isfinite(self.receive_timeout_seconds) or self.receive_timeout_seconds <= 0:
            raise ValueError("receive_timeout_seconds must be positive")
        if not 256 <= self.max_packet_size <= 65507:
            raise ValueError("max_packet_size must be in 256..65507")


def _env_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    value = env.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value")


def load_config(env: Mapping[str, str] | None = None) -> Config:
    values = os.environ if env is None else env
    return Config(
        device_id=values.get("V2X_DEVICE_ID", "UNO-Q-01"),
        broadcast_address=values.get("V2X_BROADCAST_ADDRESS", "192.168.99.255"),
        udp_port=int(values.get("V2X_UDP_PORT", "5005")),
        bridge_host=values.get("V2X_BRIDGE_HOST", "172.18.0.1"),
        bridge_tx_port=int(values.get("V2X_BRIDGE_TX_PORT", "5006")),
        bridge_rx_port=int(values.get("V2X_BRIDGE_RX_PORT", "5007")),
        tx_interval_seconds=float(values.get("V2X_TX_INTERVAL", "0.5")),
        max_message_age_seconds=float(values.get("V2X_MAX_MESSAGE_AGE", "5.0")),
        signing_key_file=Path(values.get("V2X_SIGNING_KEY", str(KEYS_DIR / "signing.key"))),
        encryption_key_file=Path(values.get("V2X_ENCRYPTION_KEY", str(KEYS_DIR / "encryption.key"))),
        trusted_keys_file=Path(values.get("V2X_TRUSTED_KEYS", str(KEYS_DIR / "trusted_senders.json"))),
        simulation_mode=_env_bool(values, "V2X_SIMULATION_MODE", False),
        test_mode=_env_bool(values, "V2X_TEST_MODE", False),
        receive_timeout_seconds=float(values.get("V2X_RECEIVE_TIMEOUT", "0.05")),
        max_packet_size=int(values.get("V2X_MAX_PACKET_SIZE", str(MAX_PACKET_SIZE))),
    )


def load_trusted_keys(path: Path) -> dict[str, bytes]:
    """Load explicit sender-ID-to-Ed25519-public-key hex registrations."""
    try:
        content = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read trusted-key registry {path}: {exc}") from exc
    if not isinstance(content, dict):
        raise ValueError("Trusted-key registry must be a JSON object")
    trusted: dict[str, bytes] = {}
    for sender_id, encoded in content.items():
        if not isinstance(sender_id, str) or not sender_id or not isinstance(encoded, str):
            raise ValueError("Trusted-key entries must map sender IDs to hex strings")
        try:
            key = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError(f"Invalid public key encoding for {sender_id}") from exc
        if len(key) != 32:
            raise ValueError(f"Ed25519 public key for {sender_id} must be 32 bytes")
        trusted[sender_id] = key
    return trusted