"""Loopback-only real SSH protocol fixture; its shell never executes commands."""
import codecs
import json
import logging
from pathlib import Path
import secrets
import socket
import threading
import time

import paramiko

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / ".local/ssh-web-fixture"


class FixtureServer(paramiko.ServerInterface):
    def __init__(self, username, password):
        self.username, self.password = username, password
        self.shell = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if secrets.compare_digest(username, self.username) and secrets.compare_digest(password, self.password):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, channel_id):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


def shell(channel, transport, username):
    channel.settimeout(.5)
    channel.sendall(b"SSH WEB FIXTURE - isolated test shell; no OS commands execute\r\n")
    prompt = username + "@ssh-fixture:~$ "
    channel.sendall(prompt.encode())
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    line, previous_cr = [], False
    deadline = time.monotonic() + 600
    while transport.is_active() and not channel.closed and time.monotonic() < deadline:
        try:
            data = channel.recv(4096)
        except socket.timeout:
            continue
        if not data:
            return
        for char in decoder.decode(data):
            if char == "\n" and previous_cr:
                previous_cr = False
                continue
            previous_cr = char == "\r"
            if char in "\r\n":
                channel.sendall(b"\r\n")
                command = "".join(line).strip()
                line = []
                if command == "exit":
                    channel.sendall(b"logout\r\n")
                    return
                if command == "whoami":
                    output = username
                elif command == "pwd":
                    output = "/fixture"
                elif command.startswith("echo "):
                    output = command[5:]
                elif command:
                    output = "fixture: unsupported command; no OS process executed"
                else:
                    output = ""
                if output:
                    channel.sendall((output + "\r\n").encode())
                channel.sendall(prompt.encode())
            elif char in ["\b", "\x7f"]:
                if line:
                    line.pop()
                    channel.sendall(b"\b \b")
            elif char == "\x03":
                line = []
                channel.sendall(("^C\r\n" + prompt).encode())
            elif char >= " " and len(line) < 2048:
                line.append(char)
                channel.sendall(char.encode())


def main():
    from scripts.archive_safety import reject_links
    for path in [DIRECTORY / "state.json", DIRECTORY / "credentials.json", DIRECTORY / "server_key"]:
        reject_links(path, ROOT)
    state = json.loads((DIRECTORY / "state.json").read_text(encoding="utf-8"))
    credentials = json.loads((DIRECTORY / "credentials.json").read_text(encoding="utf-8"))["ssh"]
    key = paramiko.RSAKey.from_private_key_file(str(DIRECTORY / "server_key"))
    logger = logging.getLogger("hostsec.fixture.ssh")
    logger.propagate = False
    logger.addHandler(logging.NullHandler())
    logger.setLevel(logging.CRITICAL + 1)
    slots = threading.BoundedSemaphore(4)

    def connection(sock):
        transport = None
        try:
            transport = paramiko.Transport(sock)
            transport.set_log_channel("hostsec.fixture.ssh")
            transport.banner_timeout = 5
            transport.auth_timeout = 5
            transport.add_server_key(key)
            server = FixtureServer(credentials["username"], credentials["password"])
            transport.start_server(server=server)
            channel = transport.accept(10)
            if channel is not None and server.shell.wait(10):
                shell(channel, transport, credentials["username"])
        except Exception:
            # A host-key probe intentionally closes before authentication.
            pass
        finally:
            if transport is not None:
                transport.close()
            else:
                sock.close()
            slots.release()

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", state["ssh_port"]))
        listener.listen(4)
        ready = DIRECTORY / "ssh-ready.json"
        ready.write_text(json.dumps({"run_id": state["run_id"], "port": state["ssh_port"]}), encoding="utf-8")
        while True:
            sock, _ = listener.accept()
            if not slots.acquire(blocking=False):
                sock.close()
                continue
            threading.Thread(target=connection, args=(sock,), daemon=True).start()


if __name__ == "__main__":
    main()
