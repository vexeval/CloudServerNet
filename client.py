# client.py
import os
import socket
import struct
import threading
from pathlib import Path
from PySide6 import QtCore, QtWidgets
# python -m pip install PySide6
import json
import hashlib, hmac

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
    conn = socket.create_connection((host, int(port)), timeout=10) #start connection "conn"
    try:
        send_json(conn, {"username":username) #start auth
        chal = receive_json(conn) #get challenge
        verifier = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(chal["salt"]), chal["iterations"])
        proof = hmac.new(verifier, chal["nonce"].encode("ascii"), hashlib.sha256).hexdigest()
        send_json(conn, {"proof": proof}) #send answer back
        reply = receive_json(conn) #reveive confirmation of successful auth
    except Exception:
        conn.close() #close connection if an error is returned by server
        raise
    if not reply.get("ok"): #close connection if authentication fails (server didn't send {"okay":true} in response)
        conn.close()
        raise PermissionError(reply.get("error", "Authentication Failed"))
    conn.settimeout(60) #timeout if server isn't responding for a long while
    return conn #returns successfully connected socket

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
        pass

    def ask_overwrite(self, path):
        pass

    def run(self):
        pass

    def upload(self, conn):
        pass

    def download(self, conn):
        pass

class MainWindow(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Cloud Transfer Client")
        self.resize(720, 620)
        self.comm = None
        self.selected_local_file = ""
        self.connected = False

        self.host_input = QtWidgets.QLineEdit("127.0.0.1")
        self.port_input = QtWidgets.QLineEdit(DEFAULT_PORT)
        self.username_input = QtWidgets.QLineEdit()
        self.password_input = QtWidgets.QLineEdit()
        self.password_input.setEchoMode(QtWidgets.QLineEdit.Password)
        self.connect_button = QtWidgets.QPushButton("Connect")

        self.local_file_label = QtWidgets.QLabel("No local file selected")
        self.select_file_button = QtWidgets.QPushButton("Select local file")
        self.remote_folder_input = QtWidgets.QLineEdit()
        self.remote_name_input = QtWidgets.QLineEdit()
        self.remote_name_input.setPlaceholderText("Optional upload name")
        self.remote_file_input = QtWidgets.QLineEdit()
        self.remote_file_input.setPlaceholderText("Remote file path")

        self.upload_button = QtWidgets.QPushButton("Upload")
        self.download_button = QtWidgets.QPushButton("Download")
        self.delete_button = QtWidgets.QPushButton("Delete file")
        self.list_button = QtWidgets.QPushButton("Refresh directory")
        self.mkdir_button = QtWidgets.QPushButton("Create subfolder")
        self.rmdir_button = QtWidgets.QPushButton("Delete empty subfolder")
        self.up_button = QtWidgets.QPushButton("Up one folder")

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
        pass

    def start_task(self, action, values=None):
        pass

    @QtCore.Slot()
    def task_finished(self):
        pass

    def set_busy(self, busy):
        pass

    def task_complete(self, success, message, data):
        self.status_label.setText(message)

        if not success:
            msgBox = QtWidgets.QMessageBox(self)
            msgBox.setWindowTitle("Error")
            msgBox.setText(message)
            msgBox.setIcon(QtWidgets.QMessageBox.Icon.Warning)
            msgBox.exec()

    def confirm_overwrite(self, path):
        pass

    def connect_to_server(self):
        try:
            self.comm = connect_authenticated(self.host_input.text(), self.port_input.text(), self.username_input.text(), self.password_input.text())
        except PermissionError as e:
            task_complete(self, False, "Authentication Failed", 0)

    def select_local_file(self):
        pass

    def remote_target(self):
        pass

    def upload_file(self):
        pass

    def download_file(self):
        pass

    def delete_file(self):
        fileName, ok = QtWidgets.QInputDialog.getText(self, "Delete File", "Enter File Name:")
        if ok and fileName.strip():
            reply = QtWidgets.QMessageBox.question(self, "File Deletion", f"Are you sure you want to delete the '{fileName}' file?",
                                                   QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
                                                   QtWidgets.QMessageBox.StandardButton.No)
            if reply == QtWidgets.QMessageBox.StandardButton.Yes:
                send_json(self.conn, {"action":"delete", "name":fileName})

    def list_directory(self):
        pass

    def create_folder(self):
        dirName, ok = QtWidgets.QInputDialog.getText(self, "Create New Folder", "Enter Folder Name:")
        if ok and dirName.strip():
            send_json(self.conn, {"action":"mkdir", "name":dirName})

    def delete_folder(self):
        dirName, ok = QtWidgets.QInputDialog.getText(self, "Delete Folder", "Enter Folder Name:")
        if ok and dirName.strip():
            reply = QtWidgets.QMessageBox.question(self, "Folder Deletion", f"Are you sure you want to delete the '{dirName}' folder?",
                                                   QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
                                                   QtWidgets.QMessageBox.StandardButton.No)
            if reply == QtWidgets.QMessageBox.StandardButton.Yes:
                send_json(self.conn, {"action":"rmdir", "name":dirName})

    def go_up(self):
        pass

    def open_list_item(self, item):
        pass

def main():
    app = QtWidgets.QApplication([])
    window = MainWindow()
    window.show()
    app.exec()


if __name__ == "__main__":
    main()
