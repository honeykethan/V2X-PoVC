"""Bounded UDP broadcast sender and receiver for App Lab V2X communication.

Routes datagrams through the host V2X daemon bridge (127.0.0.1:5006 TX / 5007 RX)
so containerized App Lab applications do not require privileged raw interface flags.
"""

from __future__ import annotations

import socket
from typing import Tuple


class PacketTooLargeError(ValueError):
    pass


class BroadcastSender:
    """Bounded UDP sender targeting the host V2X broadcast bridge."""

    def __init__(
        self,
        address: str = "127.0.0.1",
        port: int = 5006,
        interface: str | None = None,
        max_packet_size: int = 8192,
    ) -> None:
        if not 1 <= port <= 65535:
            raise ValueError("UDP port must be in 1..65535")
        if not 1 <= max_packet_size <= 65507:
            raise ValueError("max_packet_size must be in 1..65507")

        self.destination = (address, port)
        self.max_packet_size = max_packet_size
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if interface and hasattr(socket, "SO_BINDTODEVICE"):
                try:
                    self._socket.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_BINDTODEVICE,
                        (interface + "\0").encode("utf-8"),
                    )
                except PermissionError:
                    pass
        except OSError:
            self._socket.close()
            raise

    def send(self, packet: bytes) -> int:
        if len(packet) > self.max_packet_size:
            raise PacketTooLargeError(
                f"Packet is {len(packet)} bytes; maximum is {self.max_packet_size}"
            )
        try:
            return self._socket.sendto(packet, self.destination)
        except OSError as exc:
            raise OSError(f"UDP broadcast send failed: {exc}") from exc

    def close(self) -> None:
        self._socket.close()

    def __enter__(self) -> "BroadcastSender":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class BroadcastReceiver:
    """Bounded UDP receiver listening for V2X packets forwarded by the host daemon."""

    def __init__(
        self,
        port: int = 5007,
        bind_address: str = "0.0.0.0",
        interface: str | None = None,
        timeout_seconds: float = 0.05,
        max_packet_size: int = 8192,
    ) -> None:
        if not 0 <= port <= 65535:
            raise ValueError("UDP receive port must be in 0..65535")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if not 1 <= max_packet_size <= 65507:
            raise ValueError("max_packet_size must be in 1..65507")

        self.max_packet_size = max_packet_size
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

            if interface and hasattr(socket, "SO_BINDTODEVICE"):
                try:
                    self._socket.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_BINDTODEVICE,
                        (interface + "\0").encode("utf-8"),
                    )
                except PermissionError:
                    pass

            self._socket.bind((bind_address, port))
            self._socket.settimeout(timeout_seconds)
        except OSError as exc:
            self._socket.close()
            raise OSError(f"Could not initialize UDP receiver: {exc}") from exc

    @property
    def local_address(self) -> Tuple[str, int]:
        return self._socket.getsockname()

    def receive(self) -> Tuple[bytes, Tuple[str, int]]:
        try:
            packet, address = self._socket.recvfrom(self.max_packet_size + 1)
        except socket.timeout:
            raise
        except OSError as exc:
            raise OSError(f"UDP receive failed: {exc}") from exc

        if len(packet) > self.max_packet_size:
            raise PacketTooLargeError(
                f"Received packet exceeds {self.max_packet_size} bytes"
            )
        return packet, address

    def close(self) -> None:
        self._socket.close()

    def __enter__(self) -> "BroadcastReceiver":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


# Backwards-compatible aliases
IBSSBroadcastSender = BroadcastSender
IBSSBroadcastReceiver = BroadcastReceiver