import SwiftUI
import UIKit
import CryptoKit
import Citadel
import NIOCore
import NIOSSH

// Trust on first use: no manual key entry, but reject unexpected key changes.
private enum NexusHostTrustError: Error { case changedHostKey }

private final class NexusHostTrust: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    private static let lock = NSLock()
    private let storageKey: String
    private let legacyKey: String
    private var mismatch = false

    init(server: Server) {
        let endpoint = server.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        storageKey = "codex.hostpin.v2." + endpoint + ":" + String(server.port)
        legacyKey = "codex.hostkey." + server.id.uuidString
    }

    var rejectedChangedKey: Bool {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return mismatch
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        Self.lock.lock()
        let defaults = UserDefaults.standard
        let saved = defaults.string(forKey: storageKey)
        let legacy = defaults.string(forKey: legacyKey)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let expected = saved ?? ((legacy?.isEmpty == false) ? legacy : nil)
        let accepted: Bool
        if let expected {
            accepted = (try? NIOSSHPublicKey(openSSHPublicKey: expected)) == hostKey
        } else {
            accepted = true
        }
        if accepted {
            defaults.set(String(openSSHPublicKey: hostKey), forKey: storageKey)
            defaults.removeObject(forKey: legacyKey)
        } else {
            mismatch = true
        }
        Self.lock.unlock()
        if accepted {
            validationCompletePromise.succeed(())
        } else {
            validationCompletePromise.fail(NexusHostTrustError.changedHostKey)
        }
    }
}


private struct NexusMessage: Identifiable {
    let id: String
    let role: String
    var text: String
    var detail = ""
}
private struct NexusModel: Identifiable {
    let id: String
    let title: String
    let efforts: [String]
    let defaultEffort: String
}
private struct NexusThread: Identifiable {
    let id: String
    let title: String
    let cwd: String
}
private struct NexusApproval: Identifiable {
    let id = UUID()
    let rpcID: Any
    let title: String
    let details: String
    let canApprove: Bool
}

@MainActor
private final class NexusCodex: ObservableObject {
    @Published var connected = false
    @Published var connecting = false
    @Published var busy = false
    @Published var status = "Не подключено"
    @Published var error: String?
    @Published var cwd = ""
    @Published var models: [NexusModel] = []
    @Published var model = ""
    @Published var effort = ""
    @Published var readOnly = true
    @Published var messages: [NexusMessage] = []
    @Published var threads: [NexusThread] = []
    @Published var approval: NexusApproval?
    @Published var limits = ""
    @Published var cursor: String?
    private var approvals: [NexusApproval] = []
    private var pending: [Int: String] = [:]
    private var nextID = 0
    private var pipe: AsyncStream<Data>.Continuation?
    private var task: Task<Void, Never>?
    private var ssh: SSHClient?
    private var generation = UUID()
    private var buffer = Data()
    private var threadID: String?
    private var turnID: String?
    private var queuedPrompt: String?
    private var savedThread: String?
    private var userEntryID: String?
    private var currentServer: Server?
    private var reconnectAttempts = 0
    private var lastStderr = ""

    var selectedModel: NexusModel? { models.first { $0.id == model } }
    var canSend: Bool {
        let path = cwd.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = (path as NSString).standardizingPath
        return connected && !busy && path.hasPrefix("/") && !["/", "/root", "/home"].contains(normalized)
    }
    func load(_ server: Server) {
        guard currentServer == nil else { return }
        currentServer = server
        cwd = UserDefaults.standard.string(forKey: "codex.cwd." + server.id.uuidString) ?? ""
        savedThread = UserDefaults.standard.string(forKey: "codex.thread." + server.id.uuidString)
        connect(server)
    }
    func connect(_ server: Server, automatic: Bool = false) {
        disconnect()
        if !automatic { reconnectAttempts = 0 }
        lastStderr = ""
        currentServer = server
        let hostTrust = NexusHostTrust(server: server)
        error = nil; connecting = true; status = "SSH · подключение"; buffer = Data()
        let gen = generation
        var method: SSHAuthenticationMethod = .passwordBased(username: server.username, password: Secrets.get(id: server.id))
        if server.useKey == true {
            guard let privateKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: AppKey.privateKeyData()) else {
                fail("Не удалось прочитать SSH-ключ"); return
            }
            method = .ed25519(username: server.username, privateKey: privateKey)
        }
        let auth = method
        var continuation: AsyncStream<Data>.Continuation!
        let stream = AsyncStream<Data> { continuation = $0 }
        pipe = continuation
        task = Task { [weak self] in
            do {
                let client = try await SSHClient.connect(host: server.host, port: server.port, authenticationMethod: auth,
                    hostKeyValidator: .custom(hostTrust), reconnect: .never)
                guard let self, self.generation == gen, !Task.isCancelled else { try? await client.close(); return }
                self.ssh = client
                self.status = "Codex · инициализация"
                // Private Unix socket. The app-server outlives the SSH proxy; no public port.
                // Serialize startup to avoid racing two phone connections. Never replay a prompt.
                let command = #"""
                export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.npm-global/bin:$PATH"
                command -v codex >/dev/null 2>&1 || { echo 'Codex not found in PATH' >&2; exit 127; }
                command -v python3 >/dev/null 2>&1 || { echo 'python3 is required for local socket checks' >&2; exit 127; }
                command -v flock >/dev/null 2>&1 || { echo 'flock is required for local socket startup' >&2; exit 127; }
                umask 077
                dir="$HOME/.codex/nexus-transport"
                mkdir -p "$dir" && chmod 700 "$dir" || exit 1
                sock="$dir/control.sock"
                probe() {
                  python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect(sys.argv[1]); s.close()' "$sock" >/dev/null 2>&1
                }
                (
                  flock -x 9 || exit 1
                  if ! probe; then
                    if [ -e "$sock" ]; then
                      [ -S "$sock" ] || { echo 'Unexpected control socket path' >&2; exit 1; }
                      rm -f "$sock" || exit 1
                    fi
                    nohup codex app-server --listen "unix://$sock" </dev/null >"$dir/server.log" 2>&1 9>&- &
                    i=0
                    until probe; do
                      i=$((i+1))
                      if [ "$i" -ge 60 ]; then
                        echo 'Nexus app-server failed to start; inspect ~/.codex/nexus-transport/server.log' >&2
                        exit 1
                      fi
                      sleep 0.25
                    done
                  fi
                ) 9>"$dir/start.lock" || exit 1
                # Bridge newline-delimited JSON on SSH to WebSocket text frames on the private socket.
                exec python3 -u -c '
                import base64, hashlib, os, socket, struct, sys, threading
                MAX = 16 * 1024 * 1024
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(10)
                s.connect(sys.argv[1])
                reader = s.makefile("rb")
                key = base64.b64encode(os.urandom(16)).decode("ascii")
                req = ("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                       "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                       "Sec-WebSocket-Key: " + key + "\r\n\r\n")
                s.sendall(req.encode("ascii"))
                status = reader.readline(8192)
                if not status.startswith(b"HTTP/1.1 101 "):
                    raise RuntimeError("Codex websocket handshake failed: " + repr(status))
                headers = {}
                for _ in range(100):
                    line = reader.readline(8192)
                    if line == b"\r\n":
                        break
                    if not line or b":" not in line:
                        raise RuntimeError("Invalid websocket handshake")
                    name, value = line.split(b":", 1)
                    headers[name.strip().lower()] = value.strip()
                else:
                    raise RuntimeError("Too many websocket headers")
                expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest())
                if headers.get(b"sec-websocket-accept") != expected:
                    raise RuntimeError("Invalid websocket accept")
                s.settimeout(None)
                lock = threading.Lock()
                def frame(op, data=b""):
                    n = len(data)
                    if n > MAX:
                        raise RuntimeError("Websocket message too large")
                    if n < 126:
                        length = bytes([0x80 | n])
                    elif n <= 65535:
                        length = b"\xfe" + struct.pack("!H", n)
                    else:
                        length = b"\xff" + struct.pack("!Q", n)
                    mask = os.urandom(4)
                    masked = bytes(x ^ mask[i % 4] for i, x in enumerate(data))
                    with lock:
                        s.sendall(bytes([0x80 | op]) + length + mask + masked)
                def pump():
                    try:
                        while True:
                            line = sys.stdin.buffer.readline(MAX + 1)
                            if not line:
                                break
                            if len(line) > MAX:
                                raise RuntimeError("SSH input message too large")
                            data = line.rstrip(b"\r\n")
                            if data:
                                frame(1, data)
                    except Exception as e:
                        print("Nexus input: " + str(e), file=sys.stderr)
                    finally:
                        try:
                            frame(8)
                        except Exception:
                            pass
                        try:
                            s.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                def exact(n):
                    data = reader.read(n)
                    if len(data) != n:
                        raise EOFError("Codex websocket disconnected")
                    return data
                threading.Thread(target=pump, daemon=True).start()
                fragments = bytearray()
                fragmented = False
                try:
                    while True:
                        first, second = exact(2)
                        fin, op = bool(first & 128), first & 15
                        if first & 112 or second & 128:
                            raise RuntimeError("Unexpected websocket flags")
                        size = second & 127
                        if size == 126:
                            size = struct.unpack("!H", exact(2))[0]
                        elif size == 127:
                            size = struct.unpack("!Q", exact(8))[0]
                        if size > MAX or (op >= 8 and (size > 125 or not fin)):
                            raise RuntimeError("Invalid websocket frame size")
                        data = exact(size)
                        if op == 8:
                            try:
                                frame(8, data)
                            except OSError:
                                pass
                            break
                        if op == 9:
                            frame(10, data)
                            continue
                        if op == 10:
                            continue
                        if op == 1 and not fragmented:
                            fragments = bytearray(data)
                        elif op == 0 and fragmented:
                            fragments.extend(data)
                        else:
                            raise RuntimeError("Unexpected websocket frame type")
                        if len(fragments) > MAX:
                            raise RuntimeError("Websocket message too large")
                        fragmented = not fin
                        if fin:
                            sys.stdout.buffer.write(fragments + b"\n")
                            sys.stdout.buffer.flush()
                            fragments.clear()
                except EOFError as e:
                    print(str(e), file=sys.stderr)
                finally:
                    s.close()
                ' "$sock"
                """#
                try await client.withExec(command) { inbound, outbound in
                    let writer = Task {
                        do {
                            for await data in stream {
                                try await outbound.write(ByteBuffer(bytes: Array(data)))
                            }
                        } catch {
                            if !Task.isCancelled {
                                await MainActor.run {
                                    guard self.generation == gen else { return }
                                    self.transportLost("SSH: \(error)", retry: self.connected || automatic)
                                }
                            }
                        }
                    }
                    defer { writer.cancel() }
                    await MainActor.run {
                        guard self.generation == gen else { return }
                        self.request("initialize", ["clientInfo": ["name": "nexus", "title": "Nexus iOS", "version": "1.1.3"], "capabilities": NSNull()])
                    }
                    for try await chunk in inbound {
                        switch chunk {
                        case .stdout(let bytes):
                            let data = Data(bytes.readableBytesView)
                            await MainActor.run {
                                guard self.generation == gen else { return }
                                self.receive(data)
                            }
                        case .stderr(let bytes):
                            let text = String(decoding: bytes.readableBytesView, as: UTF8.self)
                            await MainActor.run {
                                guard self.generation == gen else { return }
                                self.lastStderr = String((self.lastStderr + text).suffix(1200))
                                if !self.connected { self.status = String(text.prefix(160)) }
                            }
                        }
                    }
                }
                try? await client.close()
                if self.generation == gen {
                    self.transportLost(self.connected ? "SSH-канал закрыт" : "Codex завершился до инициализации", retry: self.connected || automatic)
                }
            } catch {
                guard let self, self.generation == gen else { return }
                if hostTrust.rejectedChangedKey {
                    self.fail("Ключ SSH-сервера изменился. Подключение заблокировано. Проверьте сервер у провайдера.")
                } else {
                    self.transportLost("SSH / Codex: \(error)", retry: self.connected || automatic)
                }
            }
        }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 40_000_000_000)
            guard let self, self.generation == gen, self.connecting else { return }
            self.transportLost("Нет ответа от Codex. Проверьте установку Codex, SSH и авторизацию.", retry: automatic)
        }
    }
    func disconnect() {
        generation = UUID()
        pipe?.finish(); pipe = nil
        task?.cancel(); task = nil
        if let ssh { Task { try? await ssh.close() } }
        ssh = nil; connected = false; connecting = false; busy = false
        pending.removeAll(); approvals.removeAll(); approval = nil
        queuedPrompt = nil; turnID = nil; threadID = nil; userEntryID = nil
        status = "Не подключено"
    }
    private func fail(_ message: String) {
        disconnect(); error = message; status = "Ошибка соединения"
    }
    private func transportLost(_ message: String, retry: Bool) {
        let detail = lastStderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let full = detail.isEmpty ? message : message + "\n" + detail
        fail(full)
        guard retry, reconnectAttempts < 3, let server = currentServer else { return }
        reconnectAttempts += 1
        let attempt = reconnectAttempts
        let gen = generation
        status = "Переподключение \(attempt)/3"
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(attempt) * 2_000_000_000)
            guard let self, self.generation == gen, !self.connected, !self.connecting else { return }
            self.connect(server, automatic: true)
        }
    }
    private func sendObject(_ object: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { error = "Ошибка JSON"; return }
        var line = data; line.append(10); pipe?.yield(line)
    }
    private func request(_ method: String, _ params: [String: Any] = [:]) {
        nextID += 1; pending[nextID] = method
        sendObject(["id": nextID, "method": method, "params": params])
    }
    private func receive(_ data: Data) {
        buffer.append(data)
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[..<end]); buffer.removeSubrange(...end)
            guard let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
            handle(obj)
        }
        if buffer.count > 16_000_000 { fail("Слишком большой ответ Codex") }
    }
    private func handle(_ obj: [String: Any]) {
        if let method = obj["method"] as? String {
            let p = obj["params"] as? [String: Any] ?? [:]
            if let id = obj["id"] { serverRequest(id, method, p) } else { event(method, p) }
            return
        }
        guard let id = obj["id"] as? Int, let method = pending.removeValue(forKey: id) else { return }
        if let e = obj["error"] as? [String: Any] {
            let msg = e["message"] as? String ?? "Неизвестная ошибка"
            if method == "initialize" { fail(msg); return }
            if method == "account/rateLimits/read" { limits = "Лимиты недоступны"; return }
            if method == "thread/resume" {
                threadID = nil; savedThread = nil
                if let server = currentServer { UserDefaults.standard.removeObject(forKey: "codex.thread." + server.id.uuidString) }
            }
            if ["thread/resume", "thread/start", "turn/start"].contains(method) {
                busy = false; queuedPrompt = nil; status = "Ошибка задачи"
            }
            error = "\(method): \(msg)"; return
        }
        let r = obj["result"] as? [String: Any] ?? [:]
        switch method {
        case "initialize":
            sendObject(["method": "initialized"])
            connecting = false; connected = true; status = "Подключено"
            let gen = generation
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 45_000_000_000)
                guard let self, self.generation == gen, self.connected else { return }
                self.reconnectAttempts = 0
            }
            request("model/list", ["limit": 100]); refreshHistory(); request("account/rateLimits/read")
            if let savedThread { resume(savedThread) }
        case "model/list":
            let data = r["data"] as? [[String: Any]] ?? []
            models = data.compactMap { m in
                guard let id = (m["model"] as? String ?? m["id"] as? String), m["hidden"] as? Bool != true else { return nil }
                let efforts = (m["supportedReasoningEfforts"] as? [[String: Any]] ?? []).compactMap { $0["reasoningEffort"] as? String }
                return NexusModel(id: id, title: m["displayName"] as? String ?? id, efforts: efforts, defaultEffort: m["defaultReasoningEffort"] as? String ?? "")
            }
            if !models.contains(where: { $0.id == model }) {
                let preferred = data.first(where: { $0["isDefault"] as? Bool == true })?["model"] as? String
                chooseModel(models.first(where: { $0.id == preferred })?.id ?? models.first?.id ?? "")
            }
        case "thread/list":
            for t in r["data"] as? [[String: Any]] ?? [] {
                guard let id = t["id"] as? String, !threads.contains(where: { $0.id == id }) else { continue }
                let title = t["name"] as? String ?? t["preview"] as? String ?? "Диалог"
                threads.append(NexusThread(id: id, title: title.isEmpty ? "Диалог" : title, cwd: t["cwd"] as? String ?? ""))
            }
            cursor = r["nextCursor"] as? String
        case "thread/start", "thread/resume":
            guard let t = r["thread"] as? [String: Any], let id = t["id"] as? String else {
                busy = false; queuedPrompt = nil; error = "Нет ID диалога"; return
            }
            threadID = id; savedThread = id; cwd = t["cwd"] as? String ?? cwd
            if let server = currentServer { UserDefaults.standard.set(id, forKey: "codex.thread." + server.id.uuidString) }
            var active = false
            if method == "thread/resume" {
                let turns = t["turns"] as? [[String: Any]] ?? []
                if !turns.isEmpty {
                    messages.removeAll()
                    for turn in turns {
                        for item in turn["items"] as? [[String: Any]] ?? [] { render(item) }
                    }
                }
                active = (t["status"] as? [String: Any])?["type"] as? String == "active"
                turnID = active ? turns.last(where: { $0["status"] as? String == "inProgress" })?["id"] as? String : nil
                if let m = r["model"] as? String { model = m }
                if let e = r["reasoningEffort"] as? String { effort = e }
                status = active ? "Codex продолжает работу…" : "Диалог восстановлен"
            }
            if let prompt = queuedPrompt { queuedPrompt = nil; startTurn(prompt) }
            else { busy = active }
        case "turn/start":
            if busy, let t = r["turn"] as? [String: Any] { turnID = t["id"] as? String }
        case "account/rateLimits/read":
            if let snapshot = r["rateLimits"] as? [String: Any] { showLimits(snapshot) }
        default: break
        }
    }
    private func showLimits(_ snapshot: [String: Any]) {
        let parts = ["primary", "secondary"].compactMap { key -> String? in
            guard let w = snapshot[key] as? [String: Any], let used = w["usedPercent"] as? Double else { return nil }
            let minutes = w["windowDurationMins"] as? Int ?? 0
            let name = minutes >= 1440 ? "\(minutes / 1440) дн." : minutes >= 60 ? "\(minutes / 60) ч." : "Лимит"
            return "\(name): осталось \(Int(max(0, 100 - used)))%"
        }
        limits = parts.isEmpty ? "Лимиты недоступны" : parts.joined(separator: " · ")
    }
    private func event(_ method: String, _ p: [String: Any]) {
        if method == "account/rateLimits/updated", let snapshot = p["rateLimits"] as? [String: Any] { showLimits(snapshot); return }
        if let id = p["threadId"] as? String, id != threadID { return }
        switch method {
        case "turn/started":
            busy = true; status = "Codex работает…"; turnID = (p["turn"] as? [String: Any])?["id"] as? String
        case "item/agentMessage/delta", "item/plan/delta":
            guard let id = p["itemId"] as? String, let delta = p["delta"] as? String else { return }
            if let i = messages.firstIndex(where: { $0.id == id }) { messages[i].text += delta }
            else { messages.append(NexusMessage(id: id, role: method.contains("plan") ? "План" : "Codex", text: delta)) }
        case "item/started", "item/completed":
            if let item = p["item"] as? [String: Any] { render(item) }
        case "turn/completed":
            busy = false; turnID = nil; userEntryID = nil; approvals.removeAll(); approval = nil; reconnectAttempts = 0
            let t = p["turn"] as? [String: Any] ?? [:]
            let state = t["status"] as? String ?? "completed"
            status = state == "completed" ? "Готово" : "Задача: \(state)"
            if let e = t["error"] as? [String: Any] { error = e["message"] as? String }
            refreshHistory(); request("account/rateLimits/read")
        case "serverRequest/resolved":
            if let requestID = p["requestId"] {
                let key = String(describing: requestID)
                approvals.removeAll { String(describing: $0.rpcID) == key }
                if let active = approval, String(describing: active.rpcID) == key { approval = approvals.isEmpty ? nil : approvals.removeFirst() }
            }
        case "error":
            if let e = p["error"] as? [String: Any] { error = e["message"] as? String }
        default: break
        }
    }
    private func render(_ item: [String: Any]) {
        guard let id = item["id"] as? String, let type = item["type"] as? String else { return }
        let entry: NexusMessage
        switch type {
        case "userMessage":
            let content = (item["content"] as? [[String: Any]] ?? []).compactMap { $0["text"] as? String }.joined(separator: "\n")
            if let local = userEntryID, let i = messages.firstIndex(where: { $0.id == local }), messages[i].text == content {
                messages[i] = NexusMessage(id: id, role: "Вы", text: content); userEntryID = nil; return
            }
            entry = NexusMessage(id: id, role: "Вы", text: content)
        case "agentMessage", "plan":
            entry = NexusMessage(id: id, role: type == "plan" ? "План" : "Codex", text: item["text"] as? String ?? "")
        case "commandExecution":
            entry = NexusMessage(id: id, role: "Терминал", text: item["command"] as? String ?? "Команда",
                detail: (item["status"] as? String ?? "") + "\n" + (item["aggregatedOutput"] as? String ?? ""))
        case "fileChange":
            let changes = item["changes"] as? [[String: Any]] ?? []
            let paths = changes.compactMap { $0["path"] as? String }.joined(separator: "\n")
            let diff = changes.map { ($0["path"] as? String ?? "") + "\n" + ($0["diff"] as? String ?? "") }.joined(separator: "\n\n")
            entry = NexusMessage(id: id, role: "Файлы", text: paths.isEmpty ? "Изменение файлов" : paths, detail: diff)
        default: return
        }
        if let i = messages.firstIndex(where: { $0.id == id }) {
            if !entry.text.isEmpty || messages[i].text.isEmpty { messages[i] = entry }
        } else { messages.append(entry) }
    }
    private func serverRequest(_ id: Any, _ method: String, _ p: [String: Any]) {
        guard method == "item/commandExecution/requestApproval" || method == "item/fileChange/requestApproval" else {
            sendObject(["id": id, "error": ["code": -32601, "message": "Unsupported request"]]); return
        }
        guard p["threadId"] as? String == threadID else { sendObject(["id": id, "result": ["decision": "decline"]]); return }
        let item = messages.first { $0.id == (p["itemId"] as? String ?? "") }
        let file = method.contains("fileChange")
        let content = file ? (item?.text ?? "") + "\n" + (item?.detail ?? "") + "\n" + (p["grantRoot"] as? String ?? "") : p["command"] as? String ?? ""
        let details = [p["reason"] as? String ?? "", p["cwd"] as? String ?? "", content].filter { !$0.isEmpty }.joined(separator: "\n\n")
        let a = NexusApproval(rpcID: id, title: file ? "Разрешить изменение файлов?" : "Разрешить команду?", details: details,
                              canApprove: !readOnly && !content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        if approval == nil { approval = a } else { approvals.append(a) }
    }
    func decide(_ accept: Bool) {
        guard let a = approval else { return }
        sendObject(["id": a.rpcID, "result": ["decision": accept && a.canApprove ? "accept" : "decline"]])
        approval = approvals.isEmpty ? nil : approvals.removeFirst()
    }
    func chooseModel(_ id: String) {
        model = id
        guard let m = selectedModel else { effort = ""; return }
        effort = m.efforts.contains("high") ? "high" : m.defaultEffort
    }
    func refreshHistory() {
        guard connected else { return }
        threads = []; cursor = nil; request("thread/list", ["limit": 50, "currentAccountOnly": true])
    }
    func moreHistory() {
        guard let cursor else { return }
        self.cursor = nil; request("thread/list", ["limit": 50, "currentAccountOnly": true, "cursor": cursor])
    }
    func resume(_ id: String) {
        guard connected, !busy else { return }
        if savedThread != id { messages.removeAll() }
        busy = true; threadID = id; status = "Загрузка истории"
        // Do not override settings of an already running turn on reattach.
        // Every new turn explicitly sets the local read/write and approval policy.
        request("thread/resume", ["threadId": id])
    }
    func newChat() {
        guard !busy else { return }
        threadID = nil; savedThread = nil; messages = []; error = nil; userEntryID = nil
        if let server = currentServer { UserDefaults.standard.removeObject(forKey: "codex.thread." + server.id.uuidString) }
        status = connected ? "Новый диалог" : "Не подключено"
    }
    func send(_ prompt: String) {
        guard canSend, !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        cwd = (cwd.trimmingCharacters(in: .whitespacesAndNewlines) as NSString).standardizingPath
        error = nil; busy = true
        if let server = currentServer { UserDefaults.standard.set(cwd, forKey: "codex.cwd." + server.id.uuidString) }
        if threadID == nil {
            queuedPrompt = prompt
            var p: [String: Any] = ["cwd": cwd, "sandbox": readOnly ? "read-only" : "workspace-write",
                "approvalPolicy": "on-request", "approvalsReviewer": "user", "ephemeral": false]
            if !model.isEmpty { p["model"] = model }
            request("thread/start", p)
        } else { startTurn(prompt) }
    }
    private func startTurn(_ prompt: String) {
        guard let id = threadID else { busy = false; return }
        let local = UUID().uuidString; userEntryID = local
        messages.append(NexusMessage(id: local, role: "Вы", text: prompt))
        let sandbox: [String: Any] = readOnly ? ["type": "readOnly", "networkAccess": false] :
            ["type": "workspaceWrite", "writableRoots": [cwd], "networkAccess": false, "excludeTmpdirEnvVar": false, "excludeSlashTmp": false]
        var p: [String: Any] = ["threadId": id, "input": [["type": "text", "text": prompt, "text_elements": [] as [String]]],
            "cwd": cwd, "approvalPolicy": "on-request", "approvalsReviewer": "user", "sandboxPolicy": sandbox]
        if !model.isEmpty { p["model"] = model }
        if !effort.isEmpty { p["effort"] = effort }
        request("turn/start", p); status = "Codex работает…"
    }
    func interrupt() {
        guard let threadID, let turnID else { return }
        request("turn/interrupt", ["threadId": threadID, "turnId": turnID]); status = "Остановка…"
    }
    var canInterrupt: Bool { turnID != nil }
}

struct CodexChatView: View {
    let server: Server
    @StateObject private var chat = NexusCodex()
    @State private var draft = ""
    @State private var showHistory = false
    @State private var showSettings = false
    @State private var showWriteWarning = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 18) {
                        if chat.messages.isEmpty {
                            VStack(spacing: 12) {
                                Image(systemName: "sparkles.rectangle.stack").font(.system(size: 42)).foregroundStyle(Theme.accent)
                                Text("Твой сервер. Твой Codex.").font(.title2.bold())
                                Text("Укажи рабочую папку и напиши задачу.").font(.subheadline).foregroundStyle(.secondary)
                                Button("Настроить проект") { showSettings = true }.buttonStyle(.bordered)
                            }.frame(maxWidth: .infinity).padding(.vertical, 60)
                        }
                        ForEach(chat.messages) { message in messageView(message) }
                        if chat.busy { ProgressView().frame(maxWidth: .infinity, alignment: .leading) }
                        Color.clear.frame(height: 1).id("end")
                    }.padding(16)
                }
                .defaultScrollAnchor(.bottom)
                .onChange(of: chat.messages.count) { _, _ in proxy.scrollTo("end", anchor: .bottom) }
            }
            if let error = chat.error { Text(error).font(.footnote).foregroundStyle(.orange).textSelection(.enabled).padding(10) }
            if let a = chat.approval {
                VStack(alignment: .leading, spacing: 10) {
                    Text(a.title).font(.headline)
                    ScrollView { Text(a.details.isEmpty ? "Недостаточно данных для подтверждения." : a.details).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 160)
                    HStack {
                        Button("Отклонить", role: .destructive) { chat.decide(false) }.buttonStyle(.bordered)
                        Spacer()
                        Button("Разрешить один раз") { chat.decide(true) }.buttonStyle(.borderedProminent).disabled(!a.canApprove)
                    }
                }.padding(12).background(.thinMaterial, in: RoundedRectangle(cornerRadius: 16)).padding(.horizontal)
            }
            composer
        }
        .background(Color.black)
        .navigationTitle("Codex")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                HStack {
                    Button { showHistory = true; chat.refreshHistory() } label: { Image(systemName: "clock.arrow.circlepath") }.disabled(chat.busy || !chat.connected)
                    Button { chat.newChat() } label: { Image(systemName: "square.and.pencil") }.disabled(chat.busy)
                    Button { showSettings = true } label: { Image(systemName: "slider.horizontal.3") }
                }
            }
        }
        .task { chat.load(server) }
        .onDisappear { chat.disconnect() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, !chat.connected, !chat.connecting { chat.connect(server) }
        }
        .sheet(isPresented: $showHistory) { history }
        .sheet(isPresented: $showSettings) { settings }
    }
    private var header: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Circle().fill(chat.connected ? Color.green : Color.orange).frame(width: 8, height: 8)
                Text(server.name.isEmpty ? server.host : server.name).font(.subheadline.weight(.semibold))
                Spacer()
                Text(chat.status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                if !chat.connected && !chat.connecting { Button { chat.connect(server) } label: { Image(systemName: "arrow.clockwise") } }
            }
            HStack {
                Button { showSettings = true } label: { Label(chat.selectedModel?.title ?? "Модель", systemImage: "chevron.down").font(.caption.bold()) }
                Text(chat.effort.isEmpty ? "Auto" : chat.effort.capitalized).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Label(chat.readOnly ? "Чтение" : "Рабочая папка", systemImage: chat.readOnly ? "lock.shield" : "pencil").font(.caption).foregroundStyle(.secondary)
            }
            Text(chat.cwd.isEmpty ? "Выберите папку проекта" : chat.cwd).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            if !chat.limits.isEmpty { Text(chat.limits).font(.caption2).foregroundStyle(.secondary) }
        }.padding(14)
    }
    @ViewBuilder private func messageView(_ m: NexusMessage) -> some View {
        if m.role == "Вы" {
            HStack { Spacer(minLength: 35); Text(m.text).textSelection(.enabled).padding(12).background(Color.white.opacity(0.13), in: RoundedRectangle(cornerRadius: 18)) }
        } else if m.role == "Codex" || m.role == "План" {
            VStack(alignment: .leading, spacing: 8) {
                Label(m.role, systemImage: m.role == "Codex" ? "sparkles" : "list.bullet").font(.caption.bold()).foregroundStyle(Theme.accent)
                Text(m.text).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                Button { UIPasteboard.general.string = m.text } label: { Label("Копировать", systemImage: "doc.on.doc").font(.caption) }.foregroundStyle(.secondary)
            }
        } else {
            DisclosureGroup {
                Text(m.detail.isEmpty ? m.text : m.detail).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                Button("Копировать") { UIPasteboard.general.string = m.text + "\n" + m.detail }
            } label: {
                VStack(alignment: .leading, spacing: 4) {
                    Label(m.role, systemImage: m.role == "Файлы" ? "doc.badge.plus" : "terminal").font(.caption.bold())
                    Text(m.text).font(.caption.monospaced()).lineLimit(3).foregroundStyle(.secondary)
                }
            }.padding(12).background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
        }
    }
    private var composer: some View {
        VStack(spacing: 8) {
            TextField("Сообщение Codex", text: $draft, axis: .vertical)
                .lineLimit(2...8).textFieldStyle(.plain).padding(.horizontal, 12).padding(.top, 12)
            HStack {
                PasteButton(payloadType: String.self) { strings in draft += strings.joined(separator: "\n") }.labelStyle(.iconOnly)
                Spacer()
                if chat.busy {
                    Button { chat.interrupt() } label: { Image(systemName: "stop.circle.fill").font(.system(size: 32)) }.disabled(!chat.canInterrupt).accessibilityLabel("Остановить")
                } else {
                    Button { let value = draft; chat.send(value); draft = "" } label: {
                        Image(systemName: "arrow.up.circle.fill").font(.system(size: 34)).foregroundStyle(Theme.accent)
                    }.disabled(!chat.canSend || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty).accessibilityLabel("Отправить")
                }
            }.padding(.horizontal, 12).padding(.bottom, 8)
        }.background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 22)).padding(12)
    }
    private var settings: some View {
        NavigationStack {
            Form {
                Section("Рабочая папка на сервере") {
                    TextField("/var/www/project", text: $chat.cwd).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Text("Укажите конкретную директорию проекта. Не используйте / или /root.").font(.caption)
                }
                Section("Модель") {
                    Picker("Модель", selection: Binding(get: { chat.model }, set: { chat.chooseModel($0) })) {
                        if chat.models.isEmpty { Text("Авто").tag("") }
                        ForEach(chat.models) { Text($0.title).tag($0.id) }
                    }
                    if let m = chat.selectedModel, !m.efforts.isEmpty {
                        Picker("Рассуждения", selection: $chat.effort) {
                            ForEach(m.efforts, id: \.self) { Text($0.capitalized).tag($0) }
                        }
                    }
                }
                Section("Разрешения") {
                    Toggle("Только чтение", isOn: Binding(get: { chat.readOnly }, set: { value in
                        if value { chat.readOnly = true } else { showWriteWarning = true }
                    }))
                    Text("Запись в рабочей папке — только после включения. Не работайте от root на боевом сервере.").font(.caption)
                }
            }
            .disabled(chat.busy)
            .navigationTitle("Настройки Codex")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Готово") { showSettings = false } } }
            .alert("Разрешить запись?", isPresented: $showWriteWarning) {
                Button("Отмена", role: .cancel) {}
                Button("Разрешить") { chat.readOnly = false }
            } message: { Text("Codex сможет менять файлы проекта. Проверьте путь и используйте отдельного пользователя.") }
        }
    }
    private var history: some View {
        NavigationStack {
            List {
                ForEach(chat.threads) { t in
                    Button { chat.resume(t.id); showHistory = false } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(t.title).lineLimit(2)
                            Text(t.cwd).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                }
                if chat.cursor != nil { Button("Ещё") { chat.moreHistory() } }
            }
            .overlay { if chat.threads.isEmpty { ContentUnavailableView("Нет диалогов", systemImage: "clock") } }
            .navigationTitle("История Codex")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Готово") { showHistory = false } } }
        }
    }
}
