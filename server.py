#!/usr/bin/env python3
import os
from pathlib import Path
import json
import argparse
import socket
import threading

HOST = os.environ.get("CLOUDHOST", "0.0.0.0")
PORT = int(os.environ.get("CLOUDPORT", "3300"))

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "Files"
DATA_DIR = BASE_DIR / "server_dat"
USER_FILE = BASE_DIR / "users.json"
METRICS_FILE = BASE_DIR / "server_metrics.csv"
BUFFER_SIZE = 1024*1024

TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".log", ".yaml", ".yml", ".cpp", ".py"}
AUDIO_EXTENSIONS = {".mp3", ".wav", ".flac", ".ogg", ".m4a"}
IMAGE_EXTENSIONS = {".png", ".jpeg", ".jpg", ".webp"}
VIDEO_EXTENSIONS = {".mp4", ".mov", ".mkv", ".avi", ".webm"}

# TODO: threading setup
active_clients = 0

def send_json(conn, message):
    pass

def receive_json(conn):
    pass

def receive_file(conn, dest, size):
    pass

def load_users():
    pass

def add_user(username):
    pass

def authenticate(conn, users):
    pass

def resolve_path(value="", allow_root=False):
    pass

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

def handle_client(conn, address, users, metrics):
    pass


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