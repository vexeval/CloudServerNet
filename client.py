# client.py
import os
import socket
import struct
import threading
from pathlib import Path, PurePosixPath
from PySide6 import QtCore, QtWidgets
# python -m pip install PySide6
import json
import hashlib, hmac
import uuid

BUFFER_SIZE = 1024*1024
DEFAULT_PORT = "3300"
DOWNLOAD_DIR = Path(__file__).resolve().parent / "Downloads"

#mirrored from server.py
def receive_exact(conn, n): #ensures the reciever reads only the bytes sent by a single request
    buf = bytearray() #collected bytes
    while len(buf) < n: #loop until found all bytes in request
            chunk = conn.recv(n - len(buf))
            if not chunk: #empty byte found, client ended connection
                raise ConnectionError("connection closed")
            buf.extend(chunk)
    return bytes(buf) #full request, nothing extra or lost

#mirrored from server.py
def send_json(conn, message):
    data = json.dumps(message).encode("utf-8") #data is python dict >> json >> bytes
    conn.sendall(struct.pack(">I", len(data)) + data) #build 4-byte header for data and send whole

#mirrored from server.py
def receive_json(conn):
    size = struct.unpack(">I", receive_exact(conn, 4))[0] #read header for message size
    if size > 1024 * 1024: #double check header size
        raise ValueError("message too large")
    return json.loads(receive_exact(conn, size)) #reads bytes specified by header


#create connection with authentication
def connect_authenticated(host, port, username, password):
    conn = socket.create_connection((host, int(port)), timeout=10)
    try:
        send_json(conn, {"type": "auth_start", "username": username})
        challenge = receive_json(conn)

        if challenge.get("type") != "auth_challenge":
            raise ConnectionError(challenge.get("error", "Server returned an invalid authentication challenge"))

        salt = bytes.fromhex(challenge["salt"])
        iterations = int(challenge["iterations"])
        if iterations < 1:
            raise ValueError("Server supplied an invalid password-hash setting")

        verifier = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        proof = hmac.new(
            verifier, challenge["nonce"].encode("ascii"), hashlib.sha256
        ).hexdigest()
        send_json(conn, {"type": "auth_proof", "proof": proof})

        result = receive_json(conn)
        if result.get("type") != "auth_result" or not result.get("ok"):
            raise PermissionError(result.get("error", "Authentication failed"))

        conn.settimeout(300)
        return conn
    except Exception:
        conn.close()
        raise

class TransferWorker(QtCore.QThread):
    completed = QtCore.Signal(bool, str, object)
    progress = QtCore.Signal(int)
    overwrite_requested = QtCore.Signal(str)

    def __init__(self, settings, action, values=None):
        super().__init__()
        self.settings = settings
        self.action = action
        self.values = values or {}
        self._overwrite_event = threading.Event()
        self._overwrite_decision = False

    @QtCore.Slot(bool)
    def set_overwrite_decision(self, decision):
        self._overwrite_decision = bool(decision)
        self._overwrite_event.set()

    def ask_overwrite(self, path):
        self._overwrite_decision = False
        self._overwrite_event.clear()
        self.overwrite_requested.emit(path)
        if not self._overwrite_event.wait(300):
            return False
        return self._overwrite_decision

    @staticmethod
    def check_response(response):
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Server reported an error"))
        return response.get("data", {})

    def run(self):
        conn = None
        try:
            conn = connect_authenticated(
                self.settings["host"],
                self.settings["port"],
                self.settings["username"],
                self.settings["password"]
            )

            if self.action == "connect":
                message = "Connected and authenticated successfully"
                result = None
            elif self.action == "list":
                result = self.list_directory(conn)
                message = f"Directory loaded ({len(result)} entries)"
            elif self.action == "mkdir":
                result = self.simple_request(conn, "mkdir", self.values["path"])
                message = "Subfolder created"
            elif self.action == "rmdir":
                result = self.simple_request(conn, "rmdir", self.values["path"])
                message = "Subfolder deleted"
            elif self.action == "delete":
                result = self.simple_request(conn, "delete", self.values["path"])
                message = "File deleted"
            elif self.action == "upload":
                result = self.upload(conn)
                message = result.get("message", "Upload complete")
            elif self.action == "download":
                result = self.download(conn)
                message = f"Downloaded to {result['path']}"
            else:
                raise ValueError(f"Unknown client action {self.action}")

            self.completed.emit(True, message, {"action": self.action, "result": result})
        except Exception as e:
            self.completed.emit(False, str(e), {"action": self.action})
        finally:
            if conn is not None:
                conn.close()
            
    def simple_request(self, conn, action, path):
        send_json(conn, {"action": action, "path": path})
        response = receive_json(conn)
        return self.check_response(response)

    def list_directory(self, conn):
        send_json(conn, {"action": "list", "path": self.values.get("path", "")})
        response = receive_json(conn)
        data = self.check_response(response)
        items = data.get("items")
        if not isinstance(items, list):
            raise ValueError("Server returned invalid directory listing")
        return items

    def upload(self, conn):
        source = Path(self.values["local_path"])
        if not source.is_file():
            raise FileNotFoundError("Selected local file no lonnger exists")

        size = source.stat().st_size
        request = {
            "action": "upload",
            "path": self.values.get("remote_path", ""),
            "filename": source.name,
            "size": size,
        }
        send_json(conn, request)
        response = receive_json(conn)

        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Upload could not be started"))

        if response.get("status") == "exists":
            existing_path = response.get("path", self.values.get("remote_path", ""))
            overwrite = self.ask_overwrite(existing_path)
            send_json(conn, {"overwrite": overwrite})
            response = receive_json(conn)
            if not response.get("ok"):
                raise RuntimeError(response.get("error", "Overwrite request failed"))
            if response.get("status") == "cancelled":
                return {"message": "Upload cancelled. existing server file was kept"}

        if response.get("status") != "ready":
            raise RuntimeError(response.get("error", "Server did not accept upload"))

        sent = 0
        with source.open("rb") as file:
            while True:
                chunk = file.read(BUFFER_SIZE)
                if not chunk:
                    break
                conn.sendall(chunk)
                sent += len(chunk)
                self.progress.emit(int(sent * 100 / size) if size else 100)

        final_response = receive_json(conn)
        self.check_response(final_response)
        if final_response.get("status") != "complete":
            raise RuntimeError("Server didn't confirm the completed upload")

        self.progress.emit(100)
        return final_response.get("data", {})

    def download(self, conn):
        remote_path = self.values["remote_path"]
        destination = Path(self.values["destination"])
        send_json(conn, {"action": "download", "path": remote_path})

        response = receive_json(conn)
        data = self.check_response(response)
        if response.get("status") != "ready":
            raise RuntimeError("Server didn't prepare download")

        size = int(data.get("size", -1))
        if size < 0:
            raise ValueError("Server returned an invalid file size")

        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.part")
        received = 0

        try:
            with temporary.open("wb") as output:
                while received < size:
                    count = min(BUFFER_SIZE, size - received)
                    chunk = receive_exact(conn, count)
                    output.write(chunk)
                    received += len(chunk)
                    self.progress.emit(int(received * 100 / size) if size else 100)
            os.replace(temporary, destination)
        finally:
            if temporary.exists():
                temporary.unlink(missing_ok=True)

        self.progress.emit(100)
        return {"path": str(destination), "size": size}


class MainWindow(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Cloud Transfer Client")
        self.resize(720, 620)
        self.worker = None
        self.selected_local_file = ""
        self.connected = False
        self.current_remote_dir = ""
        self._refresh_after_task = False

        self.host_input = QtWidgets.QLineEdit("127.0.0.1")
        self.port_input = QtWidgets.QLineEdit(DEFAULT_PORT)
        self.username_input = QtWidgets.QLineEdit()
        self.password_input = QtWidgets.QLineEdit()
        self.password_input.setEchoMode(QtWidgets.QLineEdit.Password)
        self.connect_button = QtWidgets.QPushButton("Connect")

        self.local_file_label = QtWidgets.QLabel("No local file selected")
        self.select_file_button = QtWidgets.QPushButton("Select local file")
        self.remote_folder_input = QtWidgets.QLineEdit()
        self.remote_folder_input.setPlaceholderText("Upload destination folder (blank = root)")
        self.remote_name_input = QtWidgets.QLineEdit()
        self.remote_name_input.setPlaceholderText("Optional exact upload filename (blank = automatic name)")
        self.remote_file_input = QtWidgets.QLineEdit()
        self.remote_file_input.setPlaceholderText("Selected remote file path")

        self.upload_button = QtWidgets.QPushButton("Upload")
        self.download_button = QtWidgets.QPushButton("Download")
        self.delete_button = QtWidgets.QPushButton("Delete file")
        self.list_button = QtWidgets.QPushButton("Refresh directory")
        self.mkdir_button = QtWidgets.QPushButton("Create subfolder")
        self.rmdir_button = QtWidgets.QPushButton("Delete empty subfolder")
        self.up_button = QtWidgets.QPushButton("Up one folder")

        self.current_folder_label = QtWidgets.QLabel("Current folder: / (storage root)")
        self.file_list = QtWidgets.QListWidget()
        self.status_label = QtWidgets.QLabel("Not connected")
        self.progress_bar = QtWidgets.QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)

        self.build_layout()
        self.connect_button.clicked.connect(self.connect_to_server)
        self.select_file_button.clicked.connect(self.select_local_file)
        self.upload_button.clicked.connect(self.upload_file)
        self.download_button.clicked.connect(self.download_file)
        self.delete_button.clicked.connect(self.delete_file)
        self.list_button.clicked.connect(self.list_directory)
        self.mkdir_button.clicked.connect(self.create_folder)
        self.rmdir_button.clicked.connect(self.delete_folder)
        self.up_button.clicked.connect(self.go_up)
        self.file_list.itemClicked.connect(self.select_list_item)
        self.file_list.itemDoubleClicked.connect(self.open_list_item)

    def build_layout(self):
        layout = QtWidgets.QVBoxLayout(self)

        connection_box = QtWidgets.QGroupBox("Server connection")
        connection_form = QtWidgets.QFormLayout(connection_box)
        connection_form.addRow("Server IP / host", self.host_input)
        connection_form.addRow("Port", self.port_input)
        connection_form.addRow("Username", self.username_input)
        connection_form.addRow("Password", self.password_input)
        connection_form.addRow(self.connect_button)
        layout.addWidget(connection_box)

        upload_box = QtWidgets.QGroupBox("Upload")
        upload_layout = QtWidgets.QVBoxLayout(upload_box)
        local_row = QtWidgets.QHBoxLayout()
        local_row.addWidget(self.select_file_button)
        local_row.addWidget(self.local_file_label, 1)
        upload_layout.addLayout(local_row)
        upload_layout.addWidget(self.remote_folder_input)
        upload_layout.addWidget(self.remote_name_input)
        upload_layout.addWidget(self.upload_button)
        layout.addWidget(upload_box)

        remote_box = QtWidgets.QGroupBox("Server files")
        remote_layout = QtWidgets.QVBoxLayout(remote_box)
        remote_layout.addWidget(self.current_folder_label)
        remote_layout.addWidget(self.remote_file_input)
        action_row = QtWidgets.QHBoxLayout()
        for button in (self.download_button, self.delete_button, self.list_button, self.up_button):
            action_row.addWidget(button)
        remote_layout.addLayout(action_row)
        folder_row = QtWidgets.QHBoxLayout()
        folder_row.addWidget(self.mkdir_button)
        folder_row.addWidget(self.rmdir_button)
        remote_layout.addLayout(folder_row)
        remote_layout.addWidget(self.file_list)
        layout.addWidget(remote_box, 1)

        layout.addWidget(self.progress_bar)
        layout.addWidget(self.status_label)

    def settings(self):
        host = self.host_input.text().strip()
        port = self.port_input.text().strip()
        username = self.username_input.text().strip()
        password = self.password_input.text()

        if not host or not port or not username or not password:
            raise ValueError("Enter the server address, port, username, and password")
        try:
            port_number = int(port)
        except ValueError as exc:
            raise ValueError("Server port must be a number") from exc
        if not 1 <= port_number <= 65535:
            raise ValueError("Server port must be between 1 and 65535")

        return {"host": host, "port": port_number, "username": username, "password": password}

    def start_task(self, action, values=None):
        if self.worker is not None and self.worker.isRunning():
            return
        try:
            settings = self.settings()
        except ValueError as exc:
            self.task_complete(False, str(exc), {"action": action})
            return

        self.progress_bar.setValue(0)
        self.set_busy(True)
        self.worker = TransferWorker(settings, action, values)
        self.worker.completed.connect(self.task_complete)
        self.worker.progress.connect(self.progress_bar.setValue)
        self.worker.overwrite_requested.connect(self.confirm_overwrite)
        self.worker.finished.connect(self.task_finished)
        self.worker.start()

    @QtCore.Slot()
    def task_finished(self):
        self.set_busy(False)
        self.worker = None
        if self._refresh_after_task:
            self._refresh_after_task = False
            self.start_task("list", {"path": self.current_remote_dir})

    def set_busy(self, busy):
        for widget in (
            self.connect_button,
            self.select_file_button,
            self.upload_button,
            self.download_button,
            self.delete_button,
            self.list_button,
            self.mkdir_button,
            self.rmdir_button,
            self.up_button,
            self.file_list,
        ):
            widget.setEnabled(not busy)

    @QtCore.Slot(bool, str, object)
    def task_complete(self, success, message, data):
        action = data.get("action") if isinstance(data, dict) else None
        result = data.get("result") if isinstance(data, dict) else None
        self.status_label.setText(message)

        if not success:
            self.connected = False if action == "connect" else self.connected
            dialog = QtWidgets.QMessageBox(self)
            dialog.setWindowTitle("Operation failed")
            dialog.setText(message)
            dialog.setIcon(QtWidgets.QMessageBox.Icon.Warning)
            dialog.exec()
            return

        if action == "connect":
            self.connected = True
        elif action == "list":
            self.file_list.clear()
            for entry in result:
                kind = "[DIR]" if entry.get("type") == "dir" else "[FILE]"
                size = "" if kind == "[DIR]" else f" ({entry.get('size', 0)} bytes)"
                item = QtWidgets.QListWidgetItem(f"{kind} {entry.get('name', '')}{size}")
                item.setData(QtCore.Qt.ItemDataRole.UserRole, entry)
                self.file_list.addItem(item)
            self.current_folder_label.setText(
                f"Current folder: /{self.current_remote_dir}" if self.current_remote_dir else "Current folder: / (storage root)"
            )
        elif action in {"upload", "mkdir", "rmdir", "delete"}:
            self._refresh_after_task = True

    def confirm_overwrite(self, path):
        answer = QtWidgets.QMessageBox.question(
            self,
            "File already exists",
            f"The server already has '{path}'. Overwrite it?",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.No,
        )
        if self.worker is not None:
            self.worker.set_overwrite_decision(answer == QtWidgets.QMessageBox.StandardButton.Yes)

    def connect_to_server(self):
        self.start_task("connect")

    def select_local_file(self):
        selected, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select a file")
        if selected:
            self.selected_local_file = selected
            self.local_file_label.setText(selected)

    def remote_target(self):
        if not self.selected_local_file:
            raise ValueError("Select a local file first")

        folder = self.remote_folder_input.text().strip().replace("\\", "/").strip("/")
        name = self.remote_name_input.text().strip()
        if name and ("/" in name or "\\" in name or name in {".", ".."}):
            raise ValueError("Upload filename must be a name, not a path")

        if name:
            remote_path = f"{folder}/{name}" if folder else name
        else:
            remote_path = folder

        return {
            "local_path": self.selected_local_file,
            "remote_path": remote_path,
        }

    def upload_file(self):
        try:
            values = self.remote_target()
        except ValueError as exc:
            self.task_complete(False, str(exc), {"action": "upload"})
            return
        self.start_task("upload", values)

    def download_file(self):
        remote_path = self.remote_file_input.text().strip().replace("\\", "/")
        if not remote_path:
            self.task_complete(False, "Select or enter a remote file path first", {"action": "download"})
            return

        default_name = PurePosixPath(remote_path).name
        DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
        selected, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "Save downloaded file", str(DOWNLOAD_DIR / default_name)
        )
        if selected:
            self.start_task("download", {"remote_path": remote_path, "destination": selected})

    def delete_file(self):
        remote_path = self.remote_file_input.text().strip().replace("\\", "/")
        if not remote_path:
            self.task_complete(False, "Select or enter a remote file path first", {"action": "delete"})
            return

        answer = QtWidgets.QMessageBox.question(
            self,
            "Delete file",
            f"Delete '{remote_path}' from the server?",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.No,
        )
        if answer == QtWidgets.QMessageBox.StandardButton.Yes:
            self.start_task("delete", {"path": remote_path})

    def list_directory(self):
        self.start_task("list", {"path": self.current_remote_dir})

    def create_folder(self):
        name, accepted = QtWidgets.QInputDialog.getText(self, "Create subfolder", "Folder name:")
        name = name.strip().replace("\\", "/")
        if accepted and name:
            if "/" in name or name in {".", ".."}:
                self.task_complete(False, "Enter a single folder name", {"action": "mkdir"})
                return
            path = f"{self.current_remote_dir}/{name}" if self.current_remote_dir else name
            self.start_task("mkdir", {"path": path})

    def delete_folder(self):
        item = self.file_list.currentItem()
        entry = item.data(QtCore.Qt.ItemDataRole.UserRole) if item else None
        if not entry or entry.get("type") != "dir":
            self.task_complete(False, "Select a subfolder from the directory list first", {"action": "rmdir"})
            return

        folder_name = entry["name"]
        path = f"{self.current_remote_dir}/{folder_name}" if self.current_remote_dir else folder_name
        answer = QtWidgets.QMessageBox.question(
            self,
            "Delete empty subfolder",
            f"Delete the empty folder '{path}'?",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.No,
        )
        if answer == QtWidgets.QMessageBox.StandardButton.Yes:
            self.start_task("rmdir", {"path": path})

    def go_up(self):
        if not self.current_remote_dir:
            return
        self.current_remote_dir = str(PurePosixPath(self.current_remote_dir).parent)
        if self.current_remote_dir == ".":
            self.current_remote_dir = ""
        self.list_directory()

    def select_list_item(self, item):
        entry = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if entry and entry.get("type") == "file":
            name = entry["name"]
            self.remote_file_input.setText(
                f"{self.current_remote_dir}/{name}" if self.current_remote_dir else name
            )
        else:
            self.remote_file_input.clear()

    def open_list_item(self, item):
        entry = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if not entry:
            return
        if entry.get("type") == "dir":
            name = entry["name"]
            self.current_remote_dir = (
                f"{self.current_remote_dir}/{name}" if self.current_remote_dir else name
            )
            self.list_directory()
        else:
            self.select_list_item(item)

def main():
    app = QtWidgets.QApplication([])
    window = MainWindow()
    window.show()
    app.exec()


if __name__ == "__main__":
    main()
