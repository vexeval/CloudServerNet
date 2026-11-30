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

HOST = os.environ.get("CLOUDHOST", "0.0.0.0")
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
        os.chmod(USER_FILE, 600)
    except OSError:
        pass
    print(f"ADDED USER {username}")


def authenticate(conn, users):
    identity = receive_json(conn)
    username = str(identity.get("username", ""))
    entry = users.get(username)
    nonce = secrets.token_hex(32)

    if entry:
        salt = bytes.fromhex(entry["salt"])
        verifier = bytes.fromhex(entry["verifier"])
    else:
        salt = secrets.token_bytes(16)
        verifier = secrets.token_bytes(32)

    send_json(conn, {"type": "challenge", "nonce": nonce, "salt": salt.hex(), "iterations": PBKDF2_ITERS})
    request = receive_json(conn)
    supplied_proof = str(request.get("proof", ""))
    expected = hmac.new(verifier, nonce.encode("ascii"), hashlib.sha256).hexdigest()
    valid = bool(entry) and hmac.compare_digest(expected, supplied_proof)
    if not valid:
        send_json(conn, {"ok":False, "error": "Authentication Failed"})
        return None
    send_json(conn, {"ok":True})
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

def reserve_auto_path(folder, original_name):
    pass

def release_path(key):
    pass

def file_prefix(key):
    pass

def handle_upload(conn, request):
    pass

def handle_download(conn, request):
    pass

def handle_delete(request):
    pass

def handle_directory(request):
    pass

def handle_mkdir(request):
    pass

def handle_rmdir(request):
    pass

#VERY IMPORTANT: HANDLES CLIENT REQUESTS, THE BLANK IN {"action":__, ...} FROM CLIENT REQUESTS MUCH MATCH THESE NAMES
def handle_client(conn, address, users, metrics):
    global active_clients #track active clients
    with clients_lock: 
        active_clients += 1

    try:
        conn.settimeout(60)
        username = authenticate(conn, users)
        if username is None:
            return
        while True:
            request = receive_json(conn) #wait for request
            action = request.get("action")
            #massive if statement to run requested action from recieved packet from client
            if action == "list":
                send_json(conn, handle_directory(request))
            elif action == "mkdir":
                send_json(conn, handle_mkdir(request))
            elif action == "rmdir":
                send_json(conn, handle_rmdir(request))
            elif action == "delete":
                send_json(conn, handle_delete(request))
            elif action == "upload":
                handle_upload(conn, request)
            elif action == "download":
                handle_download(conn, request)
            else:
                send_json(conn, {"ok":False, "error":"unknown action"})
    except (ConnectionError, socket.timeout): #client went idle or disconnected
        pass
    finally:
        with clients_lock:
            active_clients -= 1
        conn.close()
                


def main():
    parser = argparse.ArgumentParser(description="Server")
    parser.add_argument("--add-user", metavar="USERNAME")
    args = parser.parse_args()

    if args.add_user:
        add_user(args.add_user)
        return

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    users = load_users()
    # TODO: load metrics w/ library
    metrics = ''
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()

    try:
        while True:
            conn, address = server.accept()
            thread = threading.Thread(
                target=handle_client,
                args=(conn, address, users, metrics),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()

if __name__ == "__main__":
    main()
