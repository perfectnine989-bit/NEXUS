#!/usr/bin/env python3
"""Private, resumable JSONL transport for one Nexus Codex session."""
import collections
import fcntl
import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

MAX_LINE = 16 * 1024 * 1024
MAX_REPLAY = 32 * 1024 * 1024
MAX_EVENTS = 20000


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def read_obj(reader):
    line = reader.readline(MAX_LINE + 1)
    if not line:
        return None
    if len(line) > MAX_LINE or not line.endswith(b"\n"):
        raise ValueError("Invalid JSONL message length")
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("Expected JSON object")
    return obj


def private_dir(session):
    if not re.fullmatch(r"[0-9a-f]{32}", session):
        raise ValueError("Invalid session identifier")
    os.umask(0o077)
    root = Path.home() / ".codex" / "nexus-relay-v2"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    path = root / session
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)
    if len(os.fsencode(str(path / "s"))) >= 104:
        raise ValueError("Unix socket path is too long")
    return path


def close_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class Relay:
    def __init__(self, path):
        self.path = path
        self.epoch = uuid.uuid4().hex
        self.cv = threading.Condition()
        self.write_lock = threading.Lock()
        self.events = collections.deque()
        self.bytes = 0
        self.seq = 0
        self.received = 0
        self.client = None
        self.last_contact = time.monotonic()
        self.active_turns = set()
        self.dead = False
        self.child = subprocess.Popen(
            ["codex", "app-server", "--listen", "stdio://"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
        )
        threading.Thread(target=self.read_child, daemon=True).start()

    def record(self, payload):
        # Called while the condition lock is held.
        self.seq += 1
        data = encode(dict(payload, seq=self.seq))
        self.events.append((self.seq, data))
        self.bytes += len(data)
        while len(self.events) > 1 and (self.bytes > MAX_REPLAY or len(self.events) > MAX_EVENTS):
            _, old = self.events.popleft()
            self.bytes -= len(old)
        self.cv.notify_all()

    def read_child(self):
        try:
            while True:
                obj = read_obj(self.child.stdout)
                if obj is None:
                    break
                with self.cv:
                    method = obj.get("method")
                    params = obj.get("params") or {}
                    if method == "turn/started":
                        self.active_turns.add(params.get("threadId"))
                    elif method == "turn/completed":
                        self.active_turns.discard(params.get("threadId"))
                    self.record({"nexus": "event", "message": obj})
        except Exception as exc:
            print("Codex output:", exc, file=sys.stderr, flush=True)
        finally:
            with self.cv:
                self.dead = True
                self.cv.notify_all()

    def write_child(self, client, obj):
        if obj.get("nexus") != "write" or type(obj.get("write")) is not int or not isinstance(obj.get("message"), dict):
            raise ValueError("Invalid relay write")
        number = obj["write"]
        with self.write_lock:
            with self.cv:
                if self.client is not client or self.dead:
                    raise ConnectionError("Client detached or Codex exited")
                if number <= self.received:
                    return
                if number != self.received + 1:
                    raise ValueError("Out-of-order relay write")
            self.child.stdin.write(encode(obj["message"]))
            self.child.stdin.flush()
            with self.cv:
                self.received = number
                self.record({"nexus": "ack", "write": number})

    def serve(self, client):
        reader = client.makefile("rb")
        sender = None
        try:
            client.settimeout(10)
            hello = read_obj(reader)
            if not hello or hello.get("nexus") != "attach" or type(hello.get("after")) is not int:
                raise ValueError("Invalid relay handshake")
            client.settimeout(None)
            with self.write_lock:
                with self.cv:
                    reset = hello.get("epoch") != self.epoch
                    after = 0 if reset else hello["after"]
                    # A different process must never receive the old client's unacknowledged writes.
                    if reset and self.seq != 0:
                        client.sendall(encode({"nexus": "gap", "reason": "Session epoch mismatch"}))
                        return
                    oldest = self.events[0][0] if self.events else self.seq + 1
                    if after < oldest - 1 or after > self.seq or self.dead:
                        client.sendall(encode({"nexus": "gap", "reason": "Replay unavailable"}))
                        return
                    previous = self.client
                    self.client = client
                    self.last_contact = time.monotonic()
                    boundary = self.seq
                    welcome = encode({"nexus": "attached", "epoch": self.epoch, "reset": reset, "received": self.received})
                    self.cv.notify_all()
                if previous is not None and previous is not client:
                    close_socket(previous)
            client.sendall(welcome)

            def send_events():
                cursor = after
                ready = False
                try:
                    while True:
                        with self.cv:
                            self.cv.wait_for(lambda: self.client is not client or self.dead or self.seq > cursor or not ready, timeout=15)
                            if self.client is not client:
                                return
                            if not ready and cursor >= boundary:
                                payload = encode({"nexus": "ready"})
                                ready = True
                                advance = None
                            elif self.seq > cursor:
                                oldest = self.events[0][0] if self.events else self.seq + 1
                                if cursor < oldest - 1:
                                    raise ValueError("Replay window exceeded")
                                # Events are contiguous; lookup is bounded by the replay window.
                                advance, payload = self.events[cursor + 1 - oldest]
                            elif self.dead:
                                payload = encode({"nexus": "closed", "reason": "Codex process exited"})
                                client.sendall(payload)
                                return
                            else:
                                continue
                        client.sendall(payload)
                        if advance is not None:
                            cursor = advance
                except (OSError, ValueError):
                    pass
                finally:
                    close_socket(client)

            sender = threading.Thread(target=send_events, daemon=True)
            sender.start()
            while True:
                obj = read_obj(reader)
                if obj is None:
                    break
                self.write_child(client, obj)
        except (OSError, ValueError, ConnectionError) as exc:
            print("Relay client:", exc, file=sys.stderr, flush=True)
        finally:
            with self.cv:
                if self.client is client:
                    self.client = None
                    self.last_contact = time.monotonic()
                    self.cv.notify_all()
            close_socket(client)
            reader.close()

    def run(self):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sockpath = str(self.path / "s")
        try:
            server.bind(sockpath)
            os.chmod(sockpath, 0o600)
            server.listen(4)
            server.settimeout(1)
            while True:
                with self.cv:
                    age = time.monotonic() - self.last_contact
                    idle = self.client is None and age > (21600 if self.active_turns else 1800)
                    if idle or (self.dead and self.client is None):
                        break
                try:
                    client, _ = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self.serve, args=(client,), daemon=True).start()
        finally:
            server.close()
            try:
                os.unlink(sockpath)
            except FileNotFoundError:
                pass
            if self.child.poll() is None:
                self.child.terminate()
                try:
                    self.child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()


def attach_socket(path):
    sockpath = path / "s"
    def connect():
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(sockpath))
            return sock
        except OSError:
            sock.close()
            return None
    with open(path / "start.lock", "a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sock = connect()
        if sock is not None:
            return sock
        if sockpath.exists():
            if not stat.S_ISSOCK(sockpath.lstat().st_mode):
                raise RuntimeError("Unexpected socket path")
            sockpath.unlink()
        with open(path / "relay.log", "ab", buffering=0) as log:
            child = subprocess.Popen([sys.executable, "-u", os.path.abspath(__file__), "daemon", path.name],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True)
        for _ in range(80):
            sock = connect()
            if sock is not None:
                return sock
            if child.poll() is not None:
                break
            time.sleep(0.25)
        raise RuntimeError("Codex relay did not start; see " + str(path / "relay.log"))


def attach(path, after, epoch):
    sock = attach_socket(path)
    sock.sendall(encode({"nexus": "attach", "after": after, "epoch": None if epoch == "-" else epoch}))
    def upload():
        try:
            while True:
                data = os.read(sys.stdin.fileno(), 65536)
                if not data:
                    break
                sock.sendall(data)
        except OSError:
            pass
        finally:
            close_socket(sock)
    threading.Thread(target=upload, daemon=True).start()
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    except OSError:
        pass
    finally:
        close_socket(sock)


if __name__ == "__main__":
    path = private_dir(sys.argv[2])
    if sys.argv[1] == "daemon":
        Relay(path).run()
    elif sys.argv[1] == "attach":
        attach(path, int(sys.argv[3]), sys.argv[4])
    else:
        raise SystemExit("Unknown mode")
