#!/usr/bin/env python3
"""Local-only MJPEG camera viewer. Access through an SSH port tunnel."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time

from pedestrian_camera import HazardFilter, PersonDetector, inside_inset_zone, load_zone, validate_zone


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--camera", type=int, default=0)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--detect", action="store_true", help="Overlay pedestrian detections")
    parser.add_argument("--rsu", action="store_true",
                        help="Run signed zone broadcasts, lights and buzzer with detection")
    parser.add_argument("--buzzer-gpio", type=int, default=26,
                        help="Buzzer BCM GPIO number (26 is physical pin 37)")
    parser.add_argument("--zone", help="Normalized road polygon JSON")
    parser.add_argument("--rotate", choices=("0", "90", "180", "270"), default="90",
                        help="Counterclockwise rotation in degrees (default: 90)")
    parser.add_argument("--fps", type=float, default=12, help="Maximum stream frames per second")
    parser.add_argument("--model-dir", help="Directory with MobileNet-SSD VOC model files; default uses HOG")
    parser.add_argument("--confidence", type=float, default=0.55, help="SSD person confidence threshold")
    parser.add_argument("--detect-hz", type=float, default=5, help="Maximum detections per second, 0 for no cap")
    parser.add_argument("--enter-frames", type=int, default=2)
    parser.add_argument("--clear-frames", type=int, default=3)
    parser.add_argument("--zone-inset", type=int, default=20,
                        help="Exclude this many pixels inside the road boundary (default: 20)")
    args = parser.parse_args()
    if args.rsu:
        args.detect = True
    if not 0 < args.fps <= 60:
        parser.error("--fps must be greater than 0 and at most 60")
    if not 0 <= args.detect_hz <= 60 or not 0 < args.confidence <= 1:
        parser.error("--detect-hz must be 0..60 and --confidence must be in (0,1]")
    if min(args.enter_frames, args.clear_frames) < 1:
        parser.error("Frame counts must be positive")
    if not 0 <= args.zone_inset <= 500:
        parser.error("--zone-inset must be between 0 and 500 pixels")
    try:
        import cv2
        import numpy as np
    except ImportError:
        parser.error("Install python3-opencv first")
    try:
        zone = load_zone(args.zone)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    camera = cv2.VideoCapture(args.camera, cv2.CAP_V4L2)
    camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
    camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
    camera.set(cv2.CAP_PROP_FPS, args.fps)
    if not camera.isOpened():
        camera.release()
        raise SystemExit("Cannot open camera")
    detector = None
    try:
        if args.detect:
            detector = PersonDetector(cv2, args.model_dir, args.confidence)
    except Exception:
        camera.release()
        raise
    state = HazardFilter(args.enter_frames, args.clear_frames)
    zone_token = secrets.token_urlsafe(32)
    zone_lock = threading.Lock()
    condition = threading.Condition()
    stop = threading.Event()
    latest = None
    frame_number = 0
    failure = None
    contour_key = None
    inner_contours = []
    controller = None
    controller_thread = None
    raw_condition = threading.Condition()
    raw_frame = None
    raw_number = 0
    raw_time = 0.0
    if args.rsu:
        from infra_tl import Controller
        try:
            controller = Controller(buzzer_gpio=args.buzzer_gpio)
        except Exception:
            camera.release()
            raise

    def read_camera():
        nonlocal raw_frame, raw_number, raw_time
        try:
            while not stop.is_set():
                ok, frame = camera.read()
                if not ok:
                    raise RuntimeError("Camera frame unavailable")
                with raw_condition:
                    raw_frame = frame
                    raw_time = time.monotonic()
                    raw_number += 1
                    raw_condition.notify_all()
        except Exception as exc:
            print(f"[CAMERA ERROR] {exc}", flush=True)
            stop.set()
            with raw_condition:
                raw_condition.notify_all()
        finally:
            camera.release()

    def capture():
        nonlocal latest, frame_number, failure, contour_key, inner_contours
        seen_raw = 0
        sample_start = time.monotonic()
        sample_count = 0
        try:
            while not stop.is_set():
                started = time.monotonic()
                with raw_condition:
                    raw_condition.wait_for(lambda: raw_number != seen_raw or stop.is_set(), timeout=3)
                    if stop.is_set():
                        break
                    if raw_number == seen_raw:
                        raise RuntimeError("Camera stopped delivering frames")
                    frame = raw_frame.copy()
                    seen_raw = raw_number
                    captured_at = raw_time
                if args.rotate == "90":
                    frame = cv2.rotate(frame, cv2.ROTATE_90_COUNTERCLOCKWISE)
                elif args.rotate == "180":
                    frame = cv2.rotate(frame, cv2.ROTATE_180)
                elif args.rotate == "270":
                    frame = cv2.rotate(frame, cv2.ROTATE_90_CLOCKWISE)
                if detector is not None:
                    height, width = frame.shape[:2]
                    boxes = detector.detect(frame)
                    inference_ms = (time.monotonic() - started) * 1000
                    road_person = False
                    with zone_lock:
                        current_zone = list(zone)
                    for x, y, w, h in boxes:
                        on_road = inside_inset_zone((x+w/2, y+h),
                                                   current_zone, width, height, args.zone_inset)
                        road_person |= on_road
                        a, b = int(x*width), int(y*height)
                        c, d = int((x+w)*width), int((y+h)*height)
                        cv2.rectangle(frame, (a,b), (c,d), (0,0,255) if on_road else (0,255,0), 2)
                        cv2.circle(frame, ((a+c)//2, d), 4, (0,0,255) if on_road else (0,255,0), -1)
                    active = state.update(road_person)
                    if controller is not None:
                        controller.update_pedestrian(active)
                    sample_count += 1
                    elapsed = time.monotonic() - sample_start
                    if elapsed >= 10:
                        print(f"[DETECTION] {sample_count/elapsed:.1f} Hz processing={inference_ms:.0f}ms "
                              f"frame_age={(time.monotonic()-captured_at)*1000:.0f}ms", flush=True)
                        sample_start, sample_count = time.monotonic(), 0
                    points = np.array([(int(x*width), int(y*height)) for x,y in current_zone], dtype=np.int32)
                    cv2.polylines(frame, [points], True, (0,255,255), 2)
                    key = (width, height, tuple(map(tuple, current_zone)), args.zone_inset)
                    if key != contour_key:
                        mask = np.zeros((height, width), dtype=np.uint8)
                        cv2.fillPoly(mask, [points], 255)
                        if args.zone_inset:
                            padded = cv2.copyMakeBorder(mask, 1, 1, 1, 1, cv2.BORDER_CONSTANT, value=0)
                            distance = cv2.distanceTransform(padded, cv2.DIST_L2, 5)[1:-1, 1:-1]
                            mask = (distance >= args.zone_inset).astype(np.uint8) * 255
                        inner_contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
                        contour_key = key
                    cv2.drawContours(frame, inner_contours, -1, (255,255,0), 2)
                    cv2.putText(frame, "PEDESTRIAN CROSSING" if active else "MONITORING",
                                (10,28), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0,255,255), 2)
                ok, jpeg = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 75])
                if not ok:
                    continue
                with condition:
                    latest = jpeg.tobytes()
                    frame_number += 1
                    condition.notify_all()
                rate = min(args.fps, args.detect_hz) if args.detect and args.detect_hz else args.fps
                stop.wait(max(0, 1 / rate - (time.monotonic() - started)))
        except Exception as exc:
            with condition:
                failure = str(exc)
                condition.notify_all()
            print(f"[CAMERA ERROR] {exc}", flush=True)
            stop.set()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/calibrate":
                if not args.zone:
                    self.send_error(400, "Start viewer with --zone to enable saving")
                    return
                try:
                    page = Path(__file__).with_name("zone_calibration.html").read_text()
                except OSError:
                    self.send_error(500, "Calibration page missing")
                    return
                with zone_lock:
                    page = page.replace("__ZONE__", json.dumps(zone)).replace("__TOKEN__", zone_token)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page.encode())
                return
            if self.path == "/":
                body = (b'<html><title>RSU camera</title><body><h2>RSU camera</h2>'
                        b'<a href="/calibrate">Calibrate road zone</a> | '
                        b'<a href="/snapshots">Alternative live view</a><br>'
                        b'<img src="/stream" alt="Live camera stream"></body></html>')
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/snapshots":
                body = b'''<html><title>RSU live snapshots</title><body>
                <h2>RSU live view</h2><img id="view" alt="Camera">
                <script>
                const view = document.getElementById("view");
                function next() { view.src = "/snapshot.jpg?t=" + Date.now(); }
                view.onload = () => setTimeout(next, 200);
                view.onerror = () => setTimeout(next, 1000);
                next();
                </script></body></html>'''
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.split("?", 1)[0] == "/snapshot.jpg":
                with condition:
                    data = latest
                if data is None or stop.is_set():
                    self.send_error(503, "Camera frame unavailable")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return
            if self.path != "/stream":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            seen = -1
            try:
                while not stop.is_set():
                    with condition:
                        condition.wait_for(lambda: frame_number != seen or failure or stop.is_set(), timeout=5)
                        if failure or stop.is_set():
                            return
                        if frame_number == seen or latest is None:
                            continue
                        data, seen = latest, frame_number
                    self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: " +
                                     str(len(data)).encode() + b"\r\n\r\n" + data + b"\r\n")
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_POST(self):
            if self.path != "/zone" or not args.zone:
                self.send_error(404)
                return
            if not secrets.compare_digest(self.headers.get("X-Zone-Token", ""), zone_token):
                self.send_error(403)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError("Invalid request size")
                points = validate_zone(json.loads(self.rfile.read(length)))
                target = Path(args.zone).resolve()
                with zone_lock:
                    with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as f:
                        temporary = f.name
                        json.dump(points, f)
                        f.write("\n")
                    try:
                        os.replace(temporary, target)
                    finally:
                        if os.path.exists(temporary):
                            os.unlink(temporary)
                    zone[:] = points
            except (ValueError, OSError, RecursionError) as exc:
                self.send_error(400, str(exc))
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Saved")

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    if controller is not None:
        def run_controller():
            try:
                controller.run(stop)
            except Exception as exc:
                print(f"[RSU ERROR] {exc}", flush=True)
                stop.set()

        controller_thread = threading.Thread(target=run_controller, daemon=True)
        controller_thread.start()
    reader = threading.Thread(target=read_camera, daemon=True)
    reader.start()
    worker = threading.Thread(target=capture, daemon=True)
    worker.start()
    print(f"Viewer listening on Pi localhost:{args.port}. Use an SSH tunnel. Ctrl+C stops it.", flush=True)
    try:
        server.timeout = 0.5
        while not stop.is_set():
            server.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        with raw_condition:
            raw_condition.notify_all()
        with condition:
            condition.notify_all()
        server.server_close()
        worker.join(timeout=2)
        reader.join(timeout=2)
        if controller_thread is not None:
            controller_thread.join(timeout=2)


if __name__ == "__main__":
    main()
