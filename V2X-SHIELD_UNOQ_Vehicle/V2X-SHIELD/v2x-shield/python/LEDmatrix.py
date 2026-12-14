"""LED matrix controller module for V2X-SHIELD on Arduino UNO Q."""

from __future__ import annotations

import sys
import threading
import time

try:
    from arduino.app_utils import Bridge
except ImportError:
    Bridge = None

try:
    from arduino.app_utils import LEDMatrix as NativeMatrix
except ImportError:
    NativeMatrix = None

# 8 rows x 13 columns (104 pixels)
SHIELD = [
    "0000023732000",
    "0000985458900",
    "0000900000900",
    "0000900000900",
    "0000550005500",
    "0000090009000",
    "0000009090000",
    "0000000900000",
]

BLANK = ["0000000000000"] * 8


class LEDMatrixController:
    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._driver = None
        self._driver_checked = False

    def _get_driver(self):
        """Lazy-load the hardware driver safely after the app is running."""
        if not self._driver_checked:
            self._driver_checked = True
            if NativeMatrix is not None:
                try:
                    self._driver = NativeMatrix()
                except Exception as exc:
                    print(f"[LEDMatrix] NativeMatrix init failed: {exc}", flush=True)
                    self._driver = None
        return self._driver

    def send_frame(self, rows: list[str]) -> bool:
        """Send a 104-character frame to the matrix hardware."""
        frame = "".join(rows)
        if len(frame) != 104:
            return False

        # 1. Native app_utils LEDMatrix driver
        driver = self._get_driver()
        if driver is not None:
            try:
                driver.load(frame)
                return True
            except Exception:
                pass

        # 2. Bridge RPC fallback
        if Bridge is not None:
            try:
                res = Bridge.call("matrix_frame", frame)
                return bool(res)
            except Exception:
                pass

        return False

    def off(self) -> None:
        """Turn matrix off and halt background animation."""
        with self._lock:
            self._stop_event.set()
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=1.0)
            self._thread = None
            self.send_frame(BLANK)

    def show_static(self) -> None:
        """Display stationary shield."""
        with self._lock:
            self._stop_event.set()
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=1.0)
            self._thread = None
            self.send_frame(SHIELD)

    def _sleep_interruptible(self, duration: float) -> bool:
        return self._stop_event.wait(timeout=duration)

    def _animation_worker(self) -> None:
        while not self._stop_event.is_set():
            # Reveal downwards
            for count in range(1, 9):
                if self._stop_event.is_set():
                    break
                self.send_frame(SHIELD[:count] + BLANK[count:])
                if self._sleep_interruptible(0.10):
                    break

            if self._stop_event.is_set():
                break

            # Hold
            self.send_frame(SHIELD)
            if self._sleep_interruptible(0.65):
                break

            # Fade
            for level in range(8, -1, -1):
                if self._stop_event.is_set():
                    break
                faded = [
                    "".join(
                        str(min(9, int(pixel) * level // 9))
                        for pixel in row
                    )
                    for row in SHIELD
                ]
                self.send_frame(faded)
                if self._sleep_interruptible(0.09):
                    break

            # Blank pause
            if self._stop_event.is_set():
                break
            self.send_frame(BLANK)
            if self._sleep_interruptible(0.25):
                break

        self.send_frame(BLANK)

    def on(self, animate: bool = True) -> None:
        """Turn matrix ON."""
        with self._lock:
            self._stop_event.set()
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=1.0)

            if animate:
                self._stop_event.clear()
                self._thread = threading.Thread(
                    target=self._animation_worker,
                    name="LEDMatrixWorker",
                    daemon=True,
                )
                self._thread.start()
            else:
                self.send_frame(SHIELD)


# Global controller without hardware attachment at import time
matrix = LEDMatrixController()

def on(animate: bool = True) -> None:
    matrix.on(animate=animate)

def off() -> None:
    matrix.off()

def show_static() -> None:
    matrix.show_static()