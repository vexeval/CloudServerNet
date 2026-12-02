#!/usr/bin/env python3
import os
from pathlib import Path, PureWindowsPath
import json
import argparse
import socket
import threading
import struct
import getpass
import secrets
import hashlib, hmac
import uuid
import time

HOST = os.environ.get("CLOUDHOST", "127.0.0.1")
PORT = int(os.environ.get("CLOUDPORT", "3300"))

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "Files"
DATA_DIR = BASE_DIR / "server_dat"
USER_FILE = BASE_DIR / "users.json"
METRICS_FILE = BASE_DIR / "server_metrics.csv"
BUFFER_SIZE = 1024*1024
PBKDF2_ITERS = 310000

TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".log", ".yaml", ".yml", ".cpp", ".py"}
AUDIO_EXTENSIONS = {".mp3", ".wav", ".flac", ".ogg", ".m4a"}
IMAGE_EXTENSIONS = {".png", ".jpeg", ".jpg", ".webp"}
VIDEO_EXTENSIONS = {".mp4", ".mov", ".mkv", ".avi", ".webm"}

active_lock = threading.Lock()
active_paths = set()
client_count_lock = threading.Lock()
active_clients = 0

def send_success(conn, data=None, **extra):
    response = {"ok":True}
    if data is not None:
        response["data"] = data
    response.update(extra)
    send_json(conn, response)

def send_error(conn, message):
    send_json(conn, {"ok": False, "error": str(message)})

def receive_exact(conn, n): #ensures the reciever reads only the bytes sent by a single request
    buf = bytearray() #collected bytes
    while len(buf) < n: #loop until found all bytes in request
            chunk = conn.recv(n - len(buf))
            if not chunk: #empty byte found, client ended connection
                raise ConnectionError("connection closed")
            buf.extend(chunk)
    return bytes(buf) #full request, nothing extra or lost

def send_json(conn, message):
    data = json.dumps(message).encode("utf-8") #data is python dict >> json >> bytes
    conn.sendall(struct.pack(">I", len(data)) + data) #build 4-byte header for data and send whole

def receive_json(conn):
    size = struct.unpack(">I", receive_exact(conn, 4))[0] #read header for message size
    if size > 1024 * 1024: #double check header size
        raise ValueError("message too large")
    return json.loads(receive_exact(conn, size)) #reads bytes specified by header

def receive_file(conn, dest, size):
    remaining = size
    with dest.open("wb") as output:
        while remaining:
            chunk = conn.recv(min(BUFFER_SIZE, remaining))
            if not chunk:
                raise ConnectionError("Upload ended before all file data arrived")
            output.write(chunk)
            remaining -= len(chunk)

def load_users():
    if not USER_FILE.exists():
        raise RuntimeError("NO USERS CONFIGURED")
    with USER_FILE.open("r", encoding='utf-8') as file:
        users = json.load(file)
    if not isinstance(users, dict) or not users:
        raise RuntimeError("User database empty or malformed. Add a user first.")
    return users

def add_user(username):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    users = {}
    if USER_FILE.exists():
        with USER_FILE.open("r", encoding="UTF-8") as file:
            users = json.load(file)
    if username in users:
        raise ValueError(f"{username} exists already")

    password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm password: ")

    if len(password) < 10:
        raise ValueError("password too short")

    if password != confirmation:
        raise ValueError("password doesn't match")

    salt = secrets.token_bytes(16)
    verifier = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    users[username] = {"salt": salt.hex(), "verifier": verifier.hex()}
    with USER_FILE.open("w", encoding="utf-8") as file:
        json.dump(users, file, indent=2)
    try:
        os.chmod(USER_FILE, 0o600)
    except OSError:
        pass
    print(f"ADDED USER {username}")


def authenticate(conn, users):
    identity = receive_json(conn)
    if identity.get("type") != "auth_start":
        send_json(conn, {"type": "auth_result", "ok":False, "error": "Invalid authentication request"})
        return None

    username = str(identity.get("username", "")).strip()
    entry = users.get(username)
    nonce = secrets.token_hex(32)

    if entry:
        try:
            salt = bytes.fromhex(entry["salt"])
            verifier = bytes.fromhex(entry["verifier"])
        except (KeyError, TypeError, ValueError):
            raise RuntimeError("The user database contains an invalid account")
    else:
        # dummy so unknowns still get challenge
        salt = secrets.token_bytes(16)
        verifier = secrets.token_bytes(32)

    send_json(conn, {"type": "auth_challenge", "nonce": nonce, "salt": salt.hex(), "iterations": PBKDF2_ITERS})
    proof_msg = receive_json(conn)
    supplied_proof = str(proof_msg.get("proof", ""))
    expected = hmac.new(verifier, nonce.encode("ascii"), hashlib.sha256).hexdigest()
    valid = (
        proof_msg.get("type") == "auth_proof" and bool(entry) and hmac.compare_digest(expected, supplied_proof)
    )
    if not valid:
        send_json(conn, {"type": "auth_result", "ok":False, "error": "Authentication failed"})
        return None
    
    send_json(conn, {"type": "auth_result", "ok": True})
    return username

def resolve_path(value="", allow_root=False):
    raw = str(value or "").replace("\\", "/").strip()
    if raw.startswith("/") or PureWindowsPath(raw).drive:
        raise ValueError("Use a path relative to the server storage dir")
    possibility = (STORAGE_DIR / raw).resolve()
    root = STORAGE_DIR.resolve()
    try:
        possibility.relative_to(root)
    except ValueError as ve:
        raise ValueError("Path outside storage dir") from ve
    if possibility == root and not allow_root:
        raise ValueError("The storage root can't be used for this")
    return possibility

def reserve_path(path):
    key = str(path.resolve())
    with active_lock:
        if any(active == key or key.startswith(active+os.sep) or active.startswith(key+os.sep) for active in active_paths):
            return None
        active_paths.add(key)
    return key

def reserve_auto_path(folder, original_name):
    ext = Path(original_name).suffix.lower()
    prefix = file_prefix(ext)
    with active_lock:
        highest = 0
        for item in folder.iterdir():
            if item.is_file() and not item.is_symlink():
                stem = item.stem
                num = stem[len(prefix):] if stem.startswith(prefix) else ""
                if num.isdigit():
                    highest = max(highest, int(num))
        for active in active_paths:
            reserved = Path(active)
            if reserved.parent == folder and reserved.stem.startswith(prefix):
                num = reserved.stem[len(prefix):]
                if num.isdigit():
                    highest = max(highest, int(num))
        num = highest+1
        while True:
            target = folder / f"{prefix}{num:03d}{ext}"
            key = str(target.resolve())
            if any(
                key.startswith(active+os.sep) or active.startswith(key+os.sep)
                for active in active_paths
            ):
                raise RuntimeError("Destination folder currently being processed")
            if key not in active_paths and not target.exists():
                active_paths.add(key)
                return target,key
            num += 1

def release_path(key):
    if key is not None:
        with active_lock:
            active_paths.discard(key)

def file_prefix(ext):
    ext = ext.lower()
    if ext in TEXT_EXTENSIONS:
        return "TS"
    if ext in AUDIO_EXTENSIONS:
        return "AU"
    if ext in IMAGE_EXTENSIONS:
        return "IM"
    if ext in VIDEO_EXTENSIONS:
        return "VD"
    return "OT"

def handle_upload(conn, request):
    original_name = Path(str(request.get("filename", "upload.bin"))).name
    tgt_txt = str(request.get("path", "")).strip()
    automatic_name = False

    try:
        size = int(request.get("size", -1))
    except (TypeError, ValueError) as e:
        raise ValueError("Upload size is invalid") from e
    if size < 0:
        raise ValueError("Upload size is invalid")

    if tgt_txt:
        requested = resolve_path(tgt_txt)
        if requested.exists() and requested.is_dir():
            folder = requested
            automatic_name = True
            target = None
        elif tgt_txt.endswith(("/", "\\")):
            folder = requested
            if not folder.is_dir():
                raise FileNotFoundError("The destination folder doesn't exist")
            automatic_name = True
            target = None
        else:
            target = requested
            folder = target.parent
            automatic_name = False
    else:
        folder = STORAGE_DIR
        target = None
        automatic_name = True

    if not folder.is_dir():
        raise FileNotFoundError("The destination folder doesn't exist. Create it first")

    if automatic_name:
        target, key = reserve_auto_path(folder, original_name)
    else:
        if target.name in {".", ".."}:
            raise ValueError("Choose a file name, not folder name")
        if target.exists() and not target.is_file():
            raise IsADirectoryError("The upload destination is not a file")
        key = reserve_path(target)

    if key is None:
        raise RuntimeError("Destination file or folder is being processed")

    temp = None
    try:
        rel_target = target.relative_to(STORAGE_DIR).as_posix()
        if target.exists():
            send_json(conn, {"ok": True, "status": "exists", "path": rel_target})
            decision = receive_json(conn)
            if not decision.get("overwrite", False):
                send_json(conn, {"ok":True, "status": "cancelled", "message": "Upload cancelled. Existing file kept"})
                return 0, 0.0, "cancelled"

        send_json(conn, {"ok":True, "status": "ready", "size": size})
        temp = folder / f".upload-{uuid.uuid4().hex}.part"
        transfer_started = time.perf_counter()
        receive_file(conn, temp, size)
        transfer_time = time.perf_counter() - transfer_started
        os.replace(temp, target)
        temp = None
        send_json(conn, {"ok": True, "status": "complete", "data": {"path": rel_target, "size": size}})
        
        return size, transfer_time, "ok"
    finally:
        if temp and temp.exists():
            temp.unlink(missing_ok=True)
        release_path(key)

def handle_download(conn, request):
    path = resolve_path(request.get("path", ""))
    if not path.is_file():
        raise FileNotFoundError("Requested file does not exist")
    key = reserve_path(path)
    if key is None:
        raise RuntimeError("File is being processed")
    try:
        size = path.stat().st_size
        send_json(conn, {"ok":True, "status": "ready", "data": {"name": path.name, "size": size}})
        transfer_started = time.perf_counter()
        with path.open("rb") as file:
            while True:
                chunk = file.read(BUFFER_SIZE)
                if not chunk:
                    break
                conn.sendall(chunk)
        return size, "ok", time.perf_counter() - transfer_started
    finally:
        release_path(key)

def handle_delete(request):
    path = resolve_path(request.get("path", ""))
    if not path.is_file():
        raise FileNotFoundError("Requested file doesn't exist")
    key = reserve_path(path)
    if key is None:
        raise RuntimeError("File is being processed and cannot be deleted")
    try:
        path.unlink()
    finally:
        release_path(key)
    return {"path": path.relative_to(STORAGE_DIR).as_posix()}

def handle_directory(request):
    folder = resolve_path(request.get("path", ""), allow_root=True)
    if not folder.is_dir():
        raise NotADirectoryError("Reqeusted folder doesn't exist")
    items = []
    for item in folder.iterdir():
        if item.is_symlink() or item.name.startswith(".upload-"):
            continue
        if item.is_dir():
            items.append({"name": item.name, "type": "dir", "size": 0})
        elif item.is_file():
            items.append({"name": item.name, "type": "file", "size": item.stat().st_size})
    items.sort(key=lambda item: (item["type"] != "dir", item["name"].lower()))
    return items

def handle_mkdir(request):
    path = resolve_path(request.get("path", ""))
    path.mkdir()
    return {"path": path.relative_to(STORAGE_DIR).as_posix()}

def handle_rmdir(request):
    path = resolve_path(request.get("path", ""))
    if not path.is_dir():
        raise FileNotFoundError("Folder doesn't exist")
    if any (path.iterdir()):
        raise OSError("Folder must be empty first")
    path.rmdir()
    return {"path": path.relative_to(STORAGE_DIR).as_posix()}

#VERY IMPORTANT: HANDLES CLIENT REQUESTS, THE BLANK IN {"action":__, ...} FROM CLIENT REQUESTS MUCH MATCH THESE NAMES
def handle_client(conn, address, users):
    global active_clients #track active clients
    with client_count_lock: 
        active_clients += 1

    username = "unknown"
    try:
        conn.settimeout(60)
        username = authenticate(conn, users)
        if username is None:
            return
        print(f"CONNECTED {username} from {address}")
        while True:
            request = receive_json(conn) #wait for request
            action = str(request.get("action", "")).lower()
            request_started = time.perf_counter()
            file_size = 0
            transfer_time = 0
            status = "ok"

            try:
                #massive if statement to run requested action from recieved packet from client
                if action == "list":
                    items = handle_directory(request)
                    send_success(conn, {"items": items})
                elif action == "mkdir":
                    send_success(conn, handle_mkdir(request))
                elif action == "rmdir":
                    send_success(conn, handle_rmdir(request))
                elif action == "delete":
                    send_success(conn, handle_delete(request))
                elif action == "upload":
                    file_size, transfer_time, status = handle_upload(conn, request)
                elif action == "download":
                    file_size, transfer_time, status = handle_download(conn, request)
                else:
                    status = "error"
                    send_error(conn, f"Unknown action {action or '(empty)'}")
            except (ValueError, TypeError, FileNotFoundError, NotADirectoryError, IsADirectoryError, FileExistsError, RuntimeError, OSError) as e:
                status = "error"
                try:
                    send_error(conn, str(e))
                except OSError:
                    break
            finally:
                # record metric
                pass
    except (ConnectionError, socket.timeout, OSError, ValueError, RuntimeError) as e: #client went idle or disconnected
        if not isinstance(e, ConnectionError):
            print(f"CLIENT ERRROR {address}: {e}")
    finally:
        with client_count_lock:
            active_clients -= 1
        conn.close()
        print(f"DISCONNECTED {address}")

def main():
    parser = argparse.ArgumentParser(description="Cloud File Sharing Server")
    parser.add_argument("--add-user", metavar="USERNAME")
    args = parser.parse_args()

    if args.add_user:
        add_user(args.add_user)
        return

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    users = load_users()
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()

    print(f"Started listening on {HOST}:{PORT}")
    try:
        while True:
            conn, address = server.accept()
            thread = threading.Thread(
                target=handle_client,
                args=(conn, address, users),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        print("\nSTOPPING server shutting down")
        pass
    finally:
        server.close()

if __name__ == "__main__":
    main()
