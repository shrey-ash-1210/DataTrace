#!/usr/bin/env python3
"""

"""

import sys
import os
import time
import json
import csv
import hashlib
import threading
import platform
from datetime import datetime,timezone
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileCreatedEvent, FileModifiedEvent, FileMovedEvent, FileDeletedEvent

try:
    import psutil
except Exception:
    psutil = None

# ---------- Configuration ----------
POLL_INTERVAL = 5
LOG_CSV = "datatrace_log.csv"
LOG_JSON = "datatrace_log.json"
# -----------------------------------

def now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def sha256_of_file(path, max_bytes=None):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            if max_bytes is None:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            else:
                remaining = max_bytes
                while remaining > 0:
                    chunk = f.read(min(8192, remaining))
                    if not chunk:
                        break
                    h.update(chunk)
                    remaining -= len(chunk)
        return h.hexdigest()
    except Exception:
        return None

def ensure_csv_headers():
    if not os.path.exists(LOG_CSV):
        with open(LOG_CSV, "w", newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(["timestamp","device_id","event","path","dest_path","size_bytes","sha256","note"])

def append_csv(row):
    ensure_csv_headers()
    with open(LOG_CSV, "a", newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(row)

def append_json(entry):
    arr = []
    if os.path.exists(LOG_JSON):
        try:
            with open(LOG_JSON, "r", encoding='utf-8') as f:
                arr = json.load(f)
        except Exception:
            arr = []
    arr.append(entry)
    with open(LOG_JSON, "w", encoding='utf-8') as f:
        json.dump(arr, f, indent=2)

class ForensicEventHandler(FileSystemEventHandler):
    def __init__(self, device_id):
        super().__init__()
        self.device_id = device_id

    def _handle(self, event, event_type, dest_path=None):
        path = getattr(event, 'src_path', None) or getattr(event, 'pathname', None)
        size = None
        sha = None
        note = ""

        if event_type in ("created","modified","moved"):
            if os.path.isfile(path):
                try:
                    size = os.path.getsize(path)
                    sha = sha256_of_file(path, max_bytes=None)
                except Exception as e:
                    note = f"hash_err:{e}"
        elif event_type == "deleted":
            note = "file_deleted"

        timestamp = now_iso()
        row = [timestamp, self.device_id, event_type, path, dest_path or "", size or "", sha or "", note]
        entry = {
            "timestamp": timestamp,
            "device_id": self.device_id,
            "event": event_type,
            "path": path,
            "dest_path": dest_path,
            "size_bytes": size,
            "sha256": sha,
            "note": note
        }

        print(f"[{timestamp}] ({self.device_id}) {event_type.upper()}: {path}" + (f" -> {dest_path}" if dest_path else ""))
        append_csv(row)
        append_json(entry)

    def on_created(self, event):
        self._handle(event, "created")

    def on_modified(self, event):
        self._handle(event, "modified")

    def on_moved(self, event):
        # event has .src_path and .dest_path
        dest = getattr(event, "dest_path", None)
        self._handle(event, "moved", dest_path=dest)

    def on_deleted(self, event):
        self._handle(event, "deleted")

# ---------- Drive detection helpers ----------
def list_candidate_mounts():
    system = platform.system().lower()
    mounts = []

    if psutil:
        try:
            for p in psutil.disk_partitions(all=False):
                mount = p.mountpoint
                dev = p.device
                if mount in ("/", os.path.expanduser("~")):
                    continue
                if any(prefix in mount for prefix in ("/media", "/run/media", "/mnt", "/Volumes")):
                    mounts.append((dev or mount, mount))
                elif platform.system().lower().startswith("win"):
                    mounts.append((dev or mount, mount))
        except Exception:
            pass

    try:
        if system.startswith("linux"):
            candidates = []
            candidates += [os.path.join("/media", x) for x in os.listdir("/media")] if os.path.exists("/media") else []
            if os.path.exists("/run/media"):
                for u in os.listdir("/run/media"):
                    path = os.path.join("/run/media", u)
                    if os.path.isdir(path):
                        for d in os.listdir(path):
                            candidates.append(os.path.join(path, d))
            candidates += [os.path.join("/mnt", d) for d in os.listdir("/mnt")] if os.path.exists("/mnt") else []
            for c in candidates:
                if os.path.ismount(c):
                    mounts.append((c, c))
        elif system.startswith("darwin"):
            if os.path.exists("/Volumes"):
                for name in os.listdir("/Volumes"):
                    path = os.path.join("/Volumes", name)
                    if os.path.ismount(path) and name != "Macintosh HD":
                        mounts.append((name, path))
    except Exception:
        pass

    uniq = {}
    for dev, m in mounts:
        if m and os.path.ismount(m):
            uniq[m] = (dev, m)
    return list(uniq.values())


class MountMonitor:
    def __init__(self, poll_interval=POLL_INTERVAL):
        self.poll_interval = poll_interval
        self.observers = {}  # mount_point -> Observer
        self.running = False
        self.lock = threading.Lock()

    def start(self):
        self.running = True
        t = threading.Thread(target=self._poll_loop, daemon=True)
        t.start()
        print("Mount monitor started. Press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("Stopping...")
            self.stop()

    def stop(self):
        with self.lock:
            self.running = False
            for obs in list(self.observers.values()):
                try:
                    obs.stop()
                    obs.join(timeout=2)
                except Exception:
                    pass
            self.observers.clear()
        print("Stopped.")

    def _poll_loop(self):
        prev = {}
        while self.running:
            found = list_candidate_mounts()
            found_map = {m: d for (d, m) in found}
            # detect new mounts
            for mount_point, device in found_map.items():
                if mount_point not in prev:
                    # New mount found
                    print(f"[{now_iso()}] Detected mount: {mount_point} (device: {device})")
                    self._start_monitor_for(mount_point, device)
            # detect removed mounts
            for mount_point in list(prev.keys()):
                if mount_point not in found_map:
                    print(f"[{now_iso()}] Detected unmount: {mount_point}")
                    self._stop_monitor_for(mount_point)

            prev = found_map
            time.sleep(self.poll_interval)

    def _start_monitor_for(self, mount_point, device_id):
        handler = ForensicEventHandler(device_id=device_id)
        obs = Observer()
        try:
            obs.schedule(handler, path=mount_point, recursive=True)
            obs.start()
            with self.lock:
                self.observers[mount_point] = obs
            # Log mount event
            entry = {
                "timestamp": now_iso(),
                "device_id": device_id,
                "event": "mounted",
                "path": mount_point
            }
            append_json(entry)
            append_csv([entry["timestamp"], device_id, "mounted", mount_point, "", "", "", ""])
        except Exception as e:
            print(f"Failed to start observer on {mount_point}: {e}")

    def _stop_monitor_for(self, mount_point):
        with self.lock:
            obs = self.observers.pop(mount_point, None)
        if obs:
            try:
                obs.stop()
                obs.join(timeout=2)
            except Exception:
                pass
        # Log unmount event
        entry = {
            "timestamp": now_iso(),
            "device_id": mount_point,
            "event": "unmounted",
            "path": mount_point
        }
        append_json(entry)
        append_csv([entry["timestamp"], mount_point, "unmounted", mount_point, "", "", "", ""])

def watch_manual_path(path):
    device_id = f"manual:{path}"
    handler = ForensicEventHandler(device_id=device_id)
    obs = Observer()
    obs.schedule(handler, path=path, recursive=True)
    obs.start()
    print(f"Monitoring {path} (press Ctrl+C to stop)...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping monitor...")
        obs.stop()
        obs.join()

def print_help():
    print("DataTrace - USB File Activity Tracker")
    print("Usage:")
    print("  python datatrace.py              -> auto-detect mounts and monitor removable drives")
    print("  python datatrace.py /path/to/mount_or_folder  -> monitor given folder (manual mode)")
    print("Examples:")
    print("  python datatrace.py")
    print("  python datatrace.py /media/user/USB_DRIVE")

if __name__ == "__main__":
    ensure_csv_headers()
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg in ("-h","--help"):
            print_help()
            sys.exit(0)
        if not os.path.exists(arg):
            print(f"ERROR: Path does not exist: {arg}")
            sys.exit(2)
        watch_manual_path(os.path.abspath(arg))
        sys.exit(0)

    monitor = MountMonitor()
    monitor.start()
