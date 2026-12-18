#!/usr/bin/env python3
"""USB camera pedestrian detection for the RSU bench prototype."""
import json
import math


# Normalized image coordinates. Calibrate for the actual camera view.
DEFAULT_ZONE = [(0.12, 0.95), (0.88, 0.95), (0.65, 0.45), (0.35, 0.45)]


def inside_polygon(point, polygon):
    """Ray casting, including points on the boundary."""
    x, y = point
    inside = False
    for i, (x1, y1) in enumerate(polygon):
        x2, y2 = polygon[(i + 1) % len(polygon)]
        cross = (x - x1) * (y2 - y1) - (y - y1) * (x2 - x1)
        if abs(cross) < 1e-9 and min(x1, x2) <= x <= max(x1, x2) and min(y1, y2) <= y <= max(y1, y2):
            return True
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            inside = not inside
    return inside


def inside_inset_zone(point, polygon, width, height, inset_px=0):
    """Test a normalized point, excluding pixels near the polygon edges."""
    if not inside_polygon(point, polygon):
        return False
    if inset_px <= 0:
        return True
    x, y = point[0] * width, point[1] * height
    for i, (ax, ay) in enumerate(polygon):
        bx, by = polygon[(i + 1) % len(polygon)]
        ax, ay, bx, by = ax * width, ay * height, bx * width, by * height
        dx, dy = bx - ax, by - ay
        length_sq = dx * dx + dy * dy
        t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / length_sq)) if length_sq else 0
        if math.hypot(x - (ax + t * dx), y - (ay + t * dy)) < inset_px:
            return False
    return True


class HazardFilter:
    """Require consecutive observations to enter and leave the hazard state."""
    def __init__(self, enter_frames=2, clear_frames=3):
        if enter_frames < 1 or clear_frames < 1:
            raise ValueError("Frame counts must be positive")
        self.enter_frames = enter_frames
        self.clear_frames = clear_frames
        self.active = False
        self.count = 0

    def update(self, detected):
        if bool(detected) == self.active:
            self.count = 0
        else:
            self.count += 1
            threshold = self.clear_frames if self.active else self.enter_frames
            if self.count >= threshold:
                self.active = not self.active
                self.count = 0
        return self.active


def load_zone(path):
    if not path:
        return DEFAULT_ZONE
    with open(path, encoding="utf-8") as f:
        zone = json.load(f)
    return validate_zone(zone)


def validate_zone(zone):
    if not isinstance(zone, list) or len(zone) < 3 or any(
        not isinstance(p, list) or len(p) != 2 or any(
            type(v) not in (int, float) or not 0 <= v <= 1 for v in p
        ) for p in zone
    ):
        raise ValueError("Zone must contain at least three normalized [x,y] points")
    return zone


class PersonDetector:
    """HOG fallback or MobileNet-SSD trained on Pascal VOC."""
    def __init__(self, cv2, model_dir=None, confidence=0.55):
        from pathlib import Path
        self.cv2 = cv2
        self.confidence = confidence
        self.net = None
        self.hog = None
        if model_dir:
            directory = Path(model_dir)
            self.net = cv2.dnn.readNetFromCaffe(
                str(directory / "deploy.prototxt"),
                str(directory / "mobilenet_iter_73000.caffemodel"))
            self.net.setPreferableBackend(cv2.dnn.DNN_BACKEND_OPENCV)
            self.net.setPreferableTarget(cv2.dnn.DNN_TARGET_CPU)
        else:
            self.hog = cv2.HOGDescriptor()
            self.hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())

    def detect(self, frame):
        """Return person boxes as normalized x, y, width, height."""
        cv2 = self.cv2
        height, width = frame.shape[:2]
        if self.net is not None:
            blob = cv2.dnn.blobFromImage(frame, 0.007843, (300, 300),
                                         (127.5, 127.5, 127.5), swapRB=False)
            self.net.setInput(blob)
            output = self.net.forward()
            boxes = []
            for row in output.reshape(-1, 7):
                if int(row[1]) != 15 or float(row[2]) < self.confidence:
                    continue
                x1, y1, x2, y2 = (max(0.0, min(1.0, float(v))) for v in row[3:7])
                if x2 > x1 and y2 > y1:
                    boxes.append((x1, y1, x2-x1, y2-y1))
            return boxes
        small_height = round(height * 320 / width)
        if small_height < 128:
            raise ValueError("Image too wide for HOG")
        small = cv2.resize(frame, (320, small_height))
        boxes, _ = self.hog.detectMultiScale(small, winStride=(8, 8),
                                             padding=(8, 8), scale=1.05)
        return [(x/320, y/small_height, w/320, h/small_height) for x,y,w,h in boxes]
