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


private struct NexusMessage: Identifiable, Codable {
    let id: String
    let role: String
    var text: String
    var detail = ""
}
private struct NexusModel: Identifiable, Codable {
    let id: String
    let title: String
    let efforts: [String]
    let defaultEffort: String
}
private struct NexusThread: Identifiable, Codable {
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
    // Keep chat state when SwiftUI recreates a screen during calls or navigation.
    private static var sessions: [String: NexusCodex] = [:]
    static func session(for server: Server) -> NexusCodex {
        let key = server.id.uuidString + "|" + server.host + "|" + String(server.port) + "|" + server.username
        if let existing = sessions[key] { return existing }
        let chat = NexusCodex()
        sessions[key] = chat
        return chat
    }
    @Published var connected = false
    @Published var connecting = false
    @Published var busy = false
    @Published var status = "Не подключено"
    @Published var error: String?
    @Published var cwd = ""
    @Published var models: [NexusModel] = []
    @Published var modelStatus = "Ожидание подключения"
    @Published var modelError: String?
    private var modelAttempts = 0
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
    private var relaySession = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    private var relayEpoch: String?
    private var lastEventSeq = 0
    private var nextWrite = 0
    private var outbox: [Int: Data] = [:]
    private var initialized = false
    private var relayReady = false
    private var wantsConnection = false
    @Published private(set) var blockedThread: String?
    private var handlingRelay = false
    private var sentThrough = 0
    private var watchdog: Task<Void, Never>?
    private var checkID: Int?
    private var checkThread: String?
    private var checkTurn: String?
    @Published private(set) var checkingTask = false

    // A checkpoint is committed before new writes are sent and after each received
    // envelope. On a fresh iOS process, reattach to the same relay/epoch rather
    // than trying to acquire a second writer on the Codex thread.
    private struct ApprovalRecord: Codable {
        let rpc: Data
        let title: String
        let details: String
        let canApprove: Bool
        init?(_ value: NexusApproval) {
            guard let data = try? JSONSerialization.data(withJSONObject: [value.rpcID]) else { return nil }
            rpc = data; title = value.title; details = value.details; canApprove = value.canApprove
        }
        func materialize() -> NexusApproval? {
            guard let ids = (try? JSONSerialization.jsonObject(with: rpc)) as? [Any], let id = ids.first else { return nil }
            return NexusApproval(rpcID: id, title: title, details: details, canApprove: canApprove)
        }
    }
    private struct Checkpoint: Codable {
        let session: String
        let epoch: String?
        let eventSeq: Int
        let writeSeq: Int
        let requestID: Int
        let outbox: [Int: Data]
        let pending: [Int: String]
        let initialized: Bool
        let thread: String?
        let savedThread: String?
        let blockedThread: String?
        let turn: String?
        let queuedPrompt: String?
        let userEntry: String?
        let busy: Bool
        let cwd: String
        let model: String
        let effort: String
        let readOnly: Bool
        let messages: [NexusMessage]
        let models: [NexusModel]
        let threads: [NexusThread]
        let limits: String
        let approvals: [ApprovalRecord]
    }
    private func checkpointURL() throws -> URL {
        guard let server = currentServer,
              let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw CocoaError(.fileNoSuchFile)
        }
        let directory = base.appendingPathComponent("NexusCodexSessions", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var excluded = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? excluded.setResourceValues(values)
        let identity = server.id.uuidString + "|" + server.host + "|" + String(server.port) + "|" + server.username
        let name = SHA256.hash(data: Data(identity.utf8)).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent(name + ".json")
    }
    @discardableResult
    private func saveCheckpoint() -> Bool {
        guard currentServer != nil else { return false }
        do {
            let waiting = ([approval].compactMap { $0 } + approvals).compactMap { ApprovalRecord($0) }
            let state = Checkpoint(session: relaySession, epoch: relayEpoch, eventSeq: lastEventSeq,
                writeSeq: nextWrite, requestID: nextID, outbox: outbox, pending: pending,
                initialized: initialized, thread: threadID, savedThread: savedThread,
                blockedThread: blockedThread, turn: turnID, queuedPrompt: queuedPrompt,
                userEntry: userEntryID, busy: busy, cwd: cwd, model: model, effort: effort,
                readOnly: readOnly, messages: messages, models: models, threads: threads,
                limits: limits, approvals: waiting)
            try JSONEncoder().encode(state).write(to: checkpointURL(), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch {
            fail("Не удалось сохранить состояние Codex: \(error.localizedDescription). Новые запросы не отправлены.")
            return false
        }
    }
    private func restoreCheckpoint() throws {
        let url = try checkpointURL()
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let state = try JSONDecoder().decode(Checkpoint.self, from: Data(contentsOf: url))
        guard state.session.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
              state.epoch == nil || state.epoch?.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
              state.eventSeq >= 0, state.writeSeq >= 0, state.requestID >= 0 else {
            throw CocoaError(.fileReadCorruptFile)
        }
        relaySession = state.session; relayEpoch = state.epoch; lastEventSeq = state.eventSeq
        nextWrite = state.writeSeq; nextID = state.requestID; outbox = state.outbox; pending = state.pending
        initialized = state.initialized; threadID = state.thread; savedThread = state.savedThread
        blockedThread = state.blockedThread; turnID = state.turn; queuedPrompt = state.queuedPrompt
        userEntryID = state.userEntry; busy = state.busy; cwd = state.cwd
        model = state.model; effort = state.effort; readOnly = state.readOnly
        messages = state.messages; models = state.models; threads = state.threads; limits = state.limits
        let waiting = state.approvals.compactMap { $0.materialize() }
        approval = waiting.first; approvals = Array(waiting.dropFirst())
    }
    private func flushOutbox() {
        guard relayReady, let pipe else { return }
        for key in outbox.keys.sorted() where key > sentThrough {
            if let data = outbox[key] { pipe.yield(data); sentThrough = key }
        }
    }

    var selectedModel: NexusModel? { models.first { $0.id == model } }
    var canSend: Bool {
        let path = cwd.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = (path as NSString).standardizingPath
        return connected && relayReady && !busy && blockedThread == nil && path.hasPrefix("/") && !["/", "/root", "/home"].contains(normalized)
    }
    func load(_ server: Server) {
        if currentServer == nil {
            currentServer = server
            cwd = UserDefaults.standard.string(forKey: "codex.cwd." + server.id.uuidString) ?? ""
            savedThread = UserDefaults.standard.string(forKey: "codex.thread." + server.id.uuidString)
            do { try restoreCheckpoint() }
            catch {
                fail("Не удалось прочитать сохранённый сеанс: \(error.localizedDescription). Не запускайте задачу повторно.")
                return
            }
        }
        currentServer = server
        wantsConnection = true
        if !connected && !connecting { connect(server) }
    }
    func suspend() {
        wantsConnection = false
        guard saveCheckpoint() else { return }
        disconnect()
        error = nil
        status = "Связь приостановлена"
    }
    func connect(_ server: Server, automatic: Bool = false) {
        wantsConnection = true
        disconnect()
        guard saveCheckpoint() else { return }
        if !automatic { reconnectAttempts = 0 }
        lastStderr = ""
        modelAttempts = 0
        modelStatus = "Подключение к Codex…"
        modelError = nil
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
                // The relay keeps the same native Codex stdio process alive across SSH connections.
                // All arguments interpolated here are base64, hex identifiers or integers.
                let command = #"""
                export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.npm-global/bin:$PATH"
                command -v codex >/dev/null 2>&1 || { echo 'Codex not found in PATH' >&2; exit 127; }
                command -v python3 >/dev/null 2>&1 || { echo 'Python 3 is required' >&2; exit 127; }
                umask 077
                dir="$HOME/.codex/nexus-relay-v2"
                mkdir -p "$dir" && chmod 700 "$dir" || exit 1
                tmp=$(mktemp "$dir/relay.XXXXXX") || exit 1
                if ! printf %s '\#(NexusRelayPayload.base64)' | base64 -d >"$tmp"; then rm -f "$tmp"; exit 1; fi
                mv -f "$tmp" "$dir/relay-v1.py" || exit 1
                exec python3 -u "$dir/relay-v1.py" attach \#(self.relaySession) \#(self.lastEventSeq) \#(self.relayEpoch ?? "-")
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
                                    self.transportLost("SSH: \(error)", retry: self.wantsConnection)
                                }
                            }
                        }
                    }
                    defer { writer.cancel() }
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
                    self.transportLost(self.connected ? "SSH-канал закрыт" : "Codex завершился до инициализации", retry: self.wantsConnection)
                }
            } catch {
                guard let self, self.generation == gen else { return }
                if hostTrust.rejectedChangedKey {
                    self.fail("Ключ SSH-сервера изменился. Подключение заблокировано. Проверьте сервер у провайдера.")
                } else {
                    self.transportLost("SSH / Codex: \(error)", retry: self.wantsConnection)
                }
            }
        }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 40_000_000_000)
            guard let self, self.generation == gen, self.connecting else { return }
            self.transportLost("Нет ответа от Codex. Проверьте установку Codex, SSH и авторизацию.", retry: self.wantsConnection)
        }
    }
    func disconnect() {
        generation = UUID()
        watchdog?.cancel(); watchdog = nil
        clearStatusCheck()
        pipe?.finish(); pipe = nil
        task?.cancel(); task = nil
        if let ssh { Task { try? await ssh.close() } }
        ssh = nil; connected = false; connecting = false; relayReady = false; sentThrough = 0
        buffer = Data()
        // Do not discard in-flight requests, approvals, messages or turn state on a transport loss.
        status = "Не подключено"
        modelStatus = "Нет соединения"
    }
    private func fail(_ message: String) {
        disconnect(); error = message; status = "Ошибка соединения"
        modelError = message
    }
    private func transportLost(_ message: String, retry: Bool) {
        let detail = lastStderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let full = detail.isEmpty ? message : message + "\n" + detail
        fail(full)
        guard retry, wantsConnection, reconnectAttempts < 3, let server = currentServer else { return }
        reconnectAttempts += 1
        let attempt = reconnectAttempts
        let gen = generation
        status = "Восстановление связи \(attempt)/3"
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(attempt) * 2_000_000_000)
            guard let self, self.generation == gen, self.wantsConnection, !self.connected, !self.connecting else { return }
            self.connect(server, automatic: true)
        }
    }
    private func clearStatusCheck() {
        // Old read-only requests may still be in the relay outbox. Their replies
        // are ignored; never remove a numbered write from the outbox itself.
        for id in Array(pending.keys) where ["thread/read", "thread/turns/list"].contains(pending[id] ?? "") {
            pending.removeValue(forKey: id)
        }
        checkID = nil; checkThread = nil; checkTurn = nil; checkingTask = false
    }
    private func startWatchdog() {
        watchdog?.cancel()
        let gen = generation
        watchdog = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, self.generation == gen, self.connected else { return }
                if self.busy { self.checkTaskStatus() }
                try? await Task.sleep(nanoseconds: 15_000_000_000)
            }
        }
    }
    func checkTaskStatus() {
        guard connected, relayReady, busy, let threadID, let turnID,
              checkID == nil, !pending.values.contains("turn/start"),
              !pending.values.contains("thread/resume") else { return }
        checkThread = threadID; checkTurn = turnID
        sendStatusCheck("thread/read", ["threadId": threadID, "includeTurns": true])
    }
    private func sendStatusCheck(_ method: String, _ params: [String: Any]) {
        let id = nextID + 1
        checkID = id; checkingTask = true
        request(method, params)
        let gen = generation
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 20_000_000_000)
            guard let self, self.generation == gen, self.checkID == id else { return }
            self.clearStatusCheck()
            // Reattach to the same relay, never create a second writer or rerun a prompt.
            self.transportLost("Codex не ответил на проверку статуса. Восстанавливаем связь.", retry: self.wantsConnection)
        }
    }
    private func reconcileStatus(_ method: String, _ response: [String: Any], thread: String, turn: String) {
        guard busy, threadID == thread, turnID == turn else { clearStatusCheck(); return }
        let turns: [[String: Any]]
        if method == "thread/read" {
            guard let info = response["thread"] as? [String: Any], info["id"] as? String == thread else {
                clearStatusCheck(); status = "Статус задачи не подтверждён"; return
            }
            turns = info["turns"] as? [[String: Any]] ?? []
            let state = info["status"] as? [String: Any] ?? [:]
            let flags = state["activeFlags"] as? [String] ?? []
            if flags.contains("waitingOnApproval") {
                status = "Ожидает подтверждения"
            } else if flags.contains("waitingOnUserInput") {
                status = "Ожидает ответа пользователя"
            }
            if !turns.contains(where: { $0["id"] as? String == turn }) {
                // Paginated threads may omit turns from thread/read.
                if state["type"] as? String == "active" {
                    clearStatusCheck()
                    if flags.isEmpty { status = "Codex работает · проверено" }
                } else {
                    sendStatusCheck("thread/turns/list", ["threadId": thread, "limit": 10, "sortDirection": "desc", "itemsView": "full"])
                }
                return
            }
        } else {
            turns = response["data"] as? [[String: Any]] ?? []
        }
        clearStatusCheck()
        guard let match = turns.first(where: { $0["id"] as? String == turn }),
              let state = match["status"] as? String else {
            status = "Статус задачи не подтверждён"; return
        }
        if state == "inProgress" {
            if status != "Ожидает подтверждения" && status != "Ожидает ответа пользователя" && status != "Остановка…" {
                status = "Codex работает · проверено"
            }
            return
        }
        guard ["completed", "interrupted", "failed"].contains(state) else {
            status = "Статус задачи не подтверждён"; return
        }
        // Never declare success based on a timer or on a previous turn.
        // Restore the final items for this exact turn if the notification was missed.
        for item in match["items"] as? [[String: Any]] ?? [] { render(item) }
        finishTurn(match)
    }
    private func finishTurn(_ turn: [String: Any]) {
        clearStatusCheck()
        busy = false; turnID = nil; userEntryID = nil
        approvals.removeAll(); approval = nil; reconnectAttempts = 0
        let state = turn["status"] as? String ?? "unknown"
        status = state == "completed" ? "Готово" : "Задача: \(state)"
        if let e = turn["error"] as? [String: Any] { error = e["message"] as? String }
        refreshHistory(); request("account/rateLimits/read")
    }
    private func sendObject(_ object: [String: Any]) {
        let number = nextWrite + 1
        let wrapper: [String: Any] = ["nexus": "write", "write": number, "message": object]
        guard let data = try? JSONSerialization.data(withJSONObject: wrapper) else { error = "Ошибка JSON"; return }
        var line = data; line.append(10)
        nextWrite = number
        outbox[number] = line
        if !handlingRelay && saveCheckpoint() { flushOutbox() }
    }
    private func acknowledge(_ number: Int) {
        for key in Array(outbox.keys) where key <= number { outbox.removeValue(forKey: key) }
    }
    private func clearRelayState() {
        relayEpoch = nil; lastEventSeq = 0; nextWrite = 0; outbox.removeAll()
        initialized = false; relayReady = false
        pending.removeAll(); approvals.removeAll(); approval = nil
        queuedPrompt = nil; turnID = nil; threadID = nil; userEntryID = nil; busy = false
        blockedThread = nil; sentThrough = 0
    }
    private func receiveRelay(_ obj: [String: Any]) {
        switch obj["nexus"] as? String {
        case "attached":
            guard let epoch = obj["epoch"] as? String,
                  epoch.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else {
                fail("Некорректный идентификатор серверного сеанса"); return
            }
            if obj["reset"] as? Bool == true || relayEpoch != epoch {
                let interrupted = relayEpoch != nil && busy
                clearRelayState()
                if interrupted { error = "Процесс Codex был перезапущен. Предыдущая задача не отправляется повторно." }
            }
            relayEpoch = epoch
            if let number = obj["received"] as? Int { acknowledge(number) }
            status = "Синхронизация диалога…"
        case "ready":
            guard relayEpoch != nil else { fail("Нет серверного сеанса"); return }
            relayReady = true
            if initialized {
                connected = true; connecting = false; reconnectAttempts = 0
                status = blockedThread != nil ? "Диалог занят" : (busy ? "Codex работает…" : "Подключено")
                modelStatus = models.isEmpty ? "Загрузка моделей…" : "Доступно моделей: \(models.count)"
                if models.isEmpty { refreshModels() }
                startWatchdog()
            } else if !pending.values.contains("initialize") {
                request("initialize", ["clientInfo": ["name": "nexus", "title": "Nexus iOS", "version": "1.2.2"], "capabilities": NSNull()])
            }
        case "event", "ack":
            guard let seq = obj["seq"] as? Int else { return }
            if seq <= lastEventSeq { return }
            guard seq == lastEventSeq + 1 else {
                transportLost("Пропущены события Codex. Восстанавливаем соединение.", retry: wantsConnection)
                return
            }
            lastEventSeq = seq
            if obj["nexus"] as? String == "ack", let number = obj["write"] as? Int {
                acknowledge(number)
            } else if let message = obj["message"] as? [String: Any] {
                handle(message)
            }
        case "gap":
            clearRelayState()
            relaySession = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            fail("Старый сеанс недоступен. Переподключитесь для загрузки истории. Задание не будет отправлено заново.")
        case "closed":
            transportLost(obj["reason"] as? String ?? "Codex завершился", retry: wantsConnection)
        default:
            fail("Неизвестный ответ серверного транспорта")
        }
    }
    private func request(_ method: String, _ params: [String: Any] = [:]) {
        nextID += 1; pending[nextID] = method
        sendObject(["id": nextID, "method": method, "params": params])
    }
    func refreshModels(reset: Bool = true) {
        guard connected else { modelStatus = "Сначала подключитесь к серверу"; return }
        guard !pending.values.contains("model/list") else { return }
        if reset { modelAttempts = 0 }
        modelAttempts += 1
        modelStatus = "Загрузка моделей… (\(modelAttempts)/3)"
        modelError = nil
        request("model/list", ["limit": 100])
        let id = nextID
        let gen = generation
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 12_000_000_000)
            guard let self, self.generation == gen, self.pending[id] == "model/list" else { return }
            self.pending.removeValue(forKey: id)
            self.modelListFailed("Codex не ответил на model/list.")
        }
    }
    private func modelListFailed(_ reason: String) {
        modelError = reason
        modelStatus = "Не удалось загрузить модели"
        guard connected, modelAttempts < 3 else { return }
        let gen = generation
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard let self, self.generation == gen, self.connected else { return }
            self.refreshModels(reset: false)
        }
    }
    func saveProjectPath() {
        guard let server = currentServer else { return }
        UserDefaults.standard.set(cwd, forKey: "codex.cwd." + server.id.uuidString)
        saveCheckpoint()
    }
    private func receive(_ data: Data) {
        let gen = generation
        buffer.append(data)
        while gen == generation, let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[..<end]); buffer.removeSubrange(...end)
            guard let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else {
                fail("Повреждённый ответ серверного транспорта"); return
            }
            handlingRelay = true
            receiveRelay(obj)
            handlingRelay = false
            guard saveCheckpoint() else { return }
            flushOutbox()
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
        if ["thread/read", "thread/turns/list"].contains(method) {
            guard checkID == id, let thread = checkThread, let turn = checkTurn else { return }
            if let e = obj["error"] as? [String: Any] {
                clearStatusCheck()
                status = "Статус задачи не подтверждён"
                error = "Проверка задачи: " + (e["message"] as? String ?? "Неизвестная ошибка")
            } else {
                reconcileStatus(method, obj["result"] as? [String: Any] ?? [:], thread: thread, turn: turn)
            }
            return
        }
        if let e = obj["error"] as? [String: Any] {
            let msg = e["message"] as? String ?? "Неизвестная ошибка"
            if method == "initialize" { fail(msg); return }
            if method == "model/list" { modelListFailed(msg); return }
            if method == "account/rateLimits/read" { limits = "Лимиты недоступны"; return }
            if method == "thread/resume" {
                let attempted = threadID ?? savedThread
                threadID = nil
                if msg.localizedCaseInsensitiveContains("active writer") {
                    savedThread = attempted
                    blockedThread = attempted
                    busy = false; queuedPrompt = nil
                    status = "Диалог занят"
                    error = "Этот диалог уже открыт другим процессом Codex. Он может ещё работать. Повторите открытие позже или создайте новый чат. Старое задание не отправляется повторно."
                    return
                }
                savedThread = nil; blockedThread = nil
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
            initialized = true
            sendObject(["method": "initialized"])
            connecting = false; connected = true; status = "Подключено"
            let gen = generation
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 45_000_000_000)
                guard let self, self.generation == gen, self.connected else { return }
                self.reconnectAttempts = 0
            }
            refreshModels(); refreshHistory(); request("account/rateLimits/read")
            if let savedThread { resume(savedThread) }
            startWatchdog()
        case "model/list":
            let data = r["data"] as? [[String: Any]] ?? []
            let loaded: [NexusModel] = data.compactMap { m in
                guard let id = (m["model"] as? String ?? m["id"] as? String), m["hidden"] as? Bool != true else { return nil }
                let efforts = (m["supportedReasoningEfforts"] as? [[String: Any]] ?? []).compactMap { $0["reasoningEffort"] as? String }
                return NexusModel(id: id, title: m["displayName"] as? String ?? id, efforts: efforts, defaultEffort: m["defaultReasoningEffort"] as? String ?? "")
            }
            guard !loaded.isEmpty else { modelListFailed("Сервер вернул пустой каталог моделей."); return }
            models = loaded
            modelStatus = "Доступно моделей: \(models.count)"
            modelError = nil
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
            threadID = id; savedThread = id; blockedThread = nil; cwd = t["cwd"] as? String ?? cwd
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
            guard let t = p["turn"] as? [String: Any],
                  let completedID = t["id"] as? String,
                  turnID == nil || turnID == completedID else { return }
            for item in t["items"] as? [[String: Any]] ?? [] { render(item) }
            finishTurn(t)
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
        guard connected, relayReady, let a = approval else { return }
        approval = approvals.isEmpty ? nil : approvals.removeFirst()
        sendObject(["id": a.rpcID, "result": ["decision": accept && a.canApprove ? "accept" : "decline"]])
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
        blockedThread = nil; error = nil
        busy = true; threadID = id; status = "Загрузка истории"
        // Do not override settings of an already running turn on reattach.
        // Every new turn explicitly sets the local read/write and approval policy.
        request("thread/resume", ["threadId": id])
    }
    func retryBlockedThread() {
        guard let id = blockedThread else { return }
        resume(id)
    }
    func newChat() {
        guard !busy else { return }
        threadID = nil; savedThread = nil; blockedThread = nil; messages = []; error = nil; userEntryID = nil
        if let server = currentServer { UserDefaults.standard.removeObject(forKey: "codex.thread." + server.id.uuidString) }
        status = connected ? "Новый диалог" : "Не подключено"
        saveCheckpoint()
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
        status = "Codex работает…"; request("turn/start", p)
    }
    func interrupt() {
        guard connected, relayReady, let threadID, let turnID else { return }
        request("turn/interrupt", ["threadId": threadID, "turnId": turnID]); status = "Остановка…"
    }
    var canInterrupt: Bool { connected && relayReady && turnID != nil }
}

@MainActor
struct CodexChatView: View {
    let server: Server
    @StateObject private var chat: NexusCodex

    init(server: Server) {
        self.server = server
        _chat = StateObject(wrappedValue: NexusCodex.session(for: server))
    }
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
            if chat.busy {
                HStack {
                    Button(chat.checkingTask ? "Проверяем…" : "Проверить задачу") { chat.checkTaskStatus() }
                        .disabled(!chat.connected || chat.checkingTask || !chat.canInterrupt)
                    Spacer()
                    Button("Переподключиться") { chat.connect(server) }.disabled(chat.connecting)
                }.font(.caption).buttonStyle(.bordered).padding(.horizontal)
            }
            if chat.blockedThread != nil {
                HStack {
                    Button("Открыть снова") { chat.retryBlockedThread() }
                    Spacer()
                    Button("Новый чат") { chat.newChat() }
                }.buttonStyle(.bordered).padding(.horizontal).disabled(!chat.connected)
            }
            if let a = chat.approval {
                VStack(alignment: .leading, spacing: 10) {
                    Text(a.title).font(.headline)
                    ScrollView { Text(a.details.isEmpty ? "Недостаточно данных для подтверждения." : a.details).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 160)
                    HStack {
                        Button("Отклонить", role: .destructive) { chat.decide(false) }.buttonStyle(.bordered).disabled(!chat.connected)
                        Spacer()
                        Button("Разрешить один раз") { chat.decide(true) }.buttonStyle(.borderedProminent).disabled(!a.canApprove || !chat.connected)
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
                    Button { chat.newChat() } label: { Image(systemName: "square.and.pencil") }.disabled(chat.busy || !chat.connected)
                    Button { showSettings = true } label: { Image(systemName: "slider.horizontal.3") }
                }
            }
        }
        .onAppear { if scenePhase == .active { chat.load(server) } }
        .onDisappear { chat.suspend() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { chat.load(server) }
            else if phase == .background { chat.suspend() }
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
                Section("Подключение") {
                    Text(chat.status).foregroundStyle(chat.connected ? Color.green : Color.secondary)
                    Button(chat.connecting ? "Подключение…" : "Переподключиться") { chat.connect(server) }
                        .disabled(chat.connecting)
                    if let problem = chat.error {
                        Text(problem).font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.orange)
                        Button("Копировать ошибку") { UIPasteboard.general.string = problem }
                    }
                }
                Section("Модель") {
                    if chat.models.isEmpty {
                        Text(chat.modelStatus).font(.subheadline).foregroundStyle(.secondary)
                        Text("Автоматический выбор сервером доступен только при активном соединении. Каталог ещё не загружен.").font(.caption)
                    } else {
                        Picker("Модель", selection: Binding(get: { chat.model }, set: { chat.chooseModel($0) })) {
                            if !chat.models.contains(where: { $0.id == chat.model }) { Text("Авто").tag(chat.model) }
                            ForEach(chat.models) { Text($0.title).tag($0.id) }
                        }
                        Text(chat.modelStatus).font(.caption).foregroundStyle(.secondary)
                    }
                    Button("Обновить список моделей") { chat.refreshModels() }.disabled(!chat.connected)
                    if let problem = chat.modelError, chat.connected {
                        Text(problem).font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.orange)
                        Button("Копировать ошибку моделей") { UIPasteboard.general.string = problem }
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
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Готово") { chat.saveProjectPath(); showSettings = false } } }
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
