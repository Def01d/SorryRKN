import Foundation
import AppKit
import Darwin

enum EngineError: LocalizedError {
    case message(String)
    case needsElevation

    var errorDescription: String? {
        switch self {
        case .message(let msg): return msg
        case .needsElevation: return "Требуется разрешение администратора для запуска системного помощника VPN/Kill Switch."
        }
    }
}

struct UnixHTTPClient {
    let socketPath: String
    let token: String

    func request(method: String, path: String, body: Data? = nil) throws -> (Int, Data) {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw EngineError.message("Не удалось создать локальный сокет")
        }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 50, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = socketPath.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw EngineError.message("Путь сокета слишком длинный")
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: pathBytes.count) { dst in
                for i in 0..<pathBytes.count {
                    dst[i] = pathBytes[i]
                }
            }
        }

        let len = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count)
        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, len)
            }
        }
        guard res == 0 else {
            throw EngineError.message("Движок SorryRKN не отвечает")
        }

        var reqStr = "\(method) \(path) HTTP/1.1\r\n"
        reqStr += "Host: localhost\r\n"
        reqStr += "X-SorryRKN-Token: \(token)\r\n"
        reqStr += "Connection: close\r\n"
        if let body {
            reqStr += "Content-Type: application/json\r\n"
            reqStr += "Content-Length: \(body.count)\r\n"
        }
        reqStr += "\r\n"

        var rawReq = Data(reqStr.utf8)
        if let body { rawReq.append(body) }

        try rawReq.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < rawReq.count {
                let n = Darwin.send(fd, base.advanced(by: sent), rawReq.count - sent, 0)
                if n <= 0 {
                    throw EngineError.message("Ошибка отправки команды движку")
                }
                sent += n
            }
        }

        var responseData = Data()
        var buffer = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = Darwin.recv(fd, &buffer, buffer.count, 0)
            if n > 0 {
                responseData.append(buffer, count: n)
            } else if n == 0 {
                break
            } else {
                if errno == EINTR { continue }
                throw EngineError.message("Ошибка чтения ответа движка")
            }
        }

        guard let sepRange = responseData.range(of: Data("\r\n\r\n".utf8)) else {
            throw EngineError.message("Некорректный HTTP-ответ от движка")
        }
        let headerText = String(data: responseData.subdata(in: 0..<sepRange.lowerBound), encoding: .utf8) ?? ""
        let statusLine = headerText.components(separatedBy: "\r\n").first ?? ""
        let parts = statusLine.split(separator: " ")
        let statusCode = parts.count >= 2 ? (Int(parts[1]) ?? 500) : 500
        var bodyData = responseData.subdata(in: sepRange.upperBound..<responseData.endIndex)
        if headerText.lowercased().contains("transfer-encoding: chunked") {
            bodyData = decodeChunkedBody(bodyData)
        }
        return (statusCode, bodyData)
    }

    private func decodeChunkedBody(_ data: Data) -> Data {
        var out = Data()
        var idx = data.startIndex
        let crlf = Data("\r\n".utf8)
        while idx < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: idx..<data.endIndex) else { break }
            let sizeStr = String(data: data.subdata(in: idx..<lineEnd.lowerBound), encoding: .utf8)?
                .split(separator: ";").first.map(String.init)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard let chunkSize = Int(sizeStr, radix: 16), chunkSize >= 0 else { break }
            idx = lineEnd.upperBound
            if chunkSize == 0 { break }
            guard let chunkEnd = data.index(idx, offsetBy: chunkSize, limitedBy: data.endIndex) else { break }
            out.append(data.subdata(in: idx..<chunkEnd))
            idx = data.index(chunkEnd, offsetBy: 2, limitedBy: data.endIndex) ?? data.endIndex
        }
        return out
    }
}

@MainActor
final class AppStore: ObservableObject {
    @Published var snapshot: StateSnapshot = .initial
    @Published var apps: [MacAppItem] = []
    @Published var busy: Bool = false
    @Published var bannerMessage: String = ""
    @Published var bannerIsError: Bool = false

    private var userProcess: Process?
    private var client: UnixHTTPClient?
    private var pollTimer: Timer?

    let dataDir: String
    let userSocketPath: String
    let userTokenPath: String
    let tunnelSocketPath = "/var/run/sorryrkn-tunnel.sock"
    let tunnelTokenPath = "/var/run/sorryrkn-tunnel.token"

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("SorryRKN", isDirectory: true)
        try? FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
        self.dataDir = appSupport.path
        self.userSocketPath = appSupport.appendingPathComponent("sorryrkn-user.sock").path
        self.userTokenPath = appSupport.appendingPathComponent("sorryrkn-user.token").path
    }

    func resourceURL(_ name: String) -> URL? {
        if let url = Bundle.main.url(forResource: name, withExtension: nil) {
            return url
        }
        let fallback = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent(name)
        return FileManager.default.fileExists(atPath: fallback.path) ? fallback : nil
    }

    func boot() {
        startUserEngineIfNeeded()
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.refreshState(silent: true)
            }
        }
        Task {
            try? await Task.sleep(nanoseconds: 350_000_000)
            await refreshState(silent: false)
            await refreshApps()
        }
    }

    func shutdownUserEngine() {
        pollTimer?.invalidate()
        pollTimer = nil
        if let proc = userProcess, proc.isRunning {
            proc.terminate()
        }
        userProcess = nil
    }

    private func startUserEngineIfNeeded() {
        guard let engineURL = resourceURL("sorryrkn-engine") else {
            bannerMessage = "Не найден встроенный бинарник sorryrkn-engine"
            bannerIsError = true
            return
        }
        if let proc = userProcess, proc.isRunning { return }
        let proc = Process()
        proc.executableURL = engineURL
        proc.arguments = [
            "user-server",
            "--socket", userSocketPath,
            "--token-file", userTokenPath,
            "--data-dir", dataDir,
            "--tunnel-socket", tunnelSocketPath,
            "--tunnel-token-file", tunnelTokenPath,
        ]
        try? proc.run()
        self.userProcess = proc

        for _ in 0..<25 {
            if let tok = try? String(contentsOfFile: userTokenPath, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !tok.isEmpty,
               FileManager.default.fileExists(atPath: userSocketPath) {
                self.client = UnixHTTPClient(socketPath: userSocketPath, token: tok)
                break
            }
            Thread.sleep(forTimeInterval: 0.08)
        }
    }

    private func ensureClient() -> UnixHTTPClient? {
        if let client { return client }
        startUserEngineIfNeeded()
        return client
    }

    private func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }

    private func elevateTunnelDaemon() throws {
        guard let engineURL = resourceURL("sorryrkn-engine"),
              let singBoxURL = resourceURL("sing-box") else {
            throw EngineError.message("Отсутствуют встроенные ресурсы движка (sorryrkn-engine / sing-box)")
        }
        let uid = getuid()
        let cmd = [
            shellQuote(engineURL.path),
            "install-helper",
            "--engine", shellQuote(engineURL.path),
            "--singbox", shellQuote(singBoxURL.path),
            "--socket", shellQuote(tunnelSocketPath),
            "--token-file", shellQuote(tunnelTokenPath),
            "--owner-uid", "\(uid)"
        ].joined(separator: " ")

        let escapedForAppleScript = cmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"/bin/sh -c \\\"\(escapedForAppleScript)\\\"\" with administrator privileges"
        var errInfo: NSDictionary?
        guard let script = NSAppleScript(source: source) else {
            throw EngineError.message("Не удалось создать запрос прав администратора")
        }
        script.executeAndReturnError(&errInfo)
        if let errInfo {
            let msg = (errInfo[NSAppleScript.errorMessage] as? String) ?? "Пользователь отменил авторизацию"
            throw EngineError.message(msg)
        }
        for _ in 0..<60 {
            if FileManager.default.fileExists(atPath: tunnelSocketPath) &&
               FileManager.default.fileExists(atPath: tunnelTokenPath) {
                return
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw EngineError.message("Системный помощник SorryRKN не запустился вовремя")
    }

    private func performJSON(method: String, path: String, payload: [String: Any]? = nil, allowElevation: Bool = false) async throws -> Data {
        guard let cli = ensureClient() else {
            throw EngineError.message("Локальный движок не готов")
        }
        let bodyData = try payload.map { try JSONSerialization.data(withJSONObject: $0) }
        var (status, data) = try await Task.detached(priority: .userInitiated) {
            try cli.request(method: method, path: path, body: bodyData)
        }.value

        if status == 428 && allowElevation {
            try elevateTunnelDaemon()
            (status, data) = try await Task.detached(priority: .userInitiated) {
                try cli.request(method: method, path: path, body: bodyData)
            }.value
        }

        if status >= 400 {
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                if let need = obj["needs_elevation"] as? Bool, need {
                    throw EngineError.needsElevation
                }
                if let msg = obj["error"] as? String, !msg.isEmpty {
                    // Also update snapshot if server returned fresh state alongside error
                    if let updated = try? JSONDecoder().decode(StateSnapshot.self, from: data) {
                        self.snapshot = updated
                    }
                    throw EngineError.message(msg)
                }
            }
            throw EngineError.message("Ошибка запроса (HTTP \(status))")
        }
        return data
    }

    func refreshState(silent: Bool = false) async {
        do {
            let data = try await performJSON(method: "GET", path: "/api/state")
            let decoded = try JSONDecoder().decode(StateSnapshot.self, from: data)
            self.snapshot = decoded
            if let err = decoded.error, !err.isEmpty {
                self.bannerMessage = err
                self.bannerIsError = true
            }
        } catch {
            if !silent {
                self.bannerMessage = error.localizedDescription
                self.bannerIsError = true
            }
        }
    }

    func refreshApps() async {
        do {
            let data = try await performJSON(method: "GET", path: "/api/apps")
            struct Resp: Codable { var apps: [MacAppItem] }
            let decoded = try JSONDecoder().decode(Resp.self, from: data)
            self.apps = decoded.apps
        } catch {
            self.bannerMessage = error.localizedDescription
            self.bannerIsError = true
        }
    }

    private func runMutation(_ work: @escaping () async throws -> Data, successNotice: String? = nil) async {
        busy = true
        defer { busy = false }
        do {
            let data = try await work()
            let decoded = try JSONDecoder().decode(StateSnapshot.self, from: data)
            self.snapshot = decoded
            if let err = decoded.error, !err.isEmpty {
                bannerMessage = err
                bannerIsError = true
            } else if let successNotice {
                bannerMessage = successNotice
                bannerIsError = false
            } else {
                bannerMessage = ""
                bannerIsError = false
            }
        } catch {
            bannerMessage = error.localizedDescription
            bannerIsError = true
        }
    }

    func connectVPN(link: String? = nil) async {
        await runMutation({
            var payload: [String: Any] = [:]
            if let link { payload["link"] = link }
            return try await self.performJSON(method: "POST", path: "/api/vpn/connect", payload: payload, allowElevation: true)
        }, successNotice: "VPN подключён")
    }

    func disconnectVPN() async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/vpn/disconnect", payload: [:])
        }, successNotice: snapshot.config.killSwitchEnabled == true ? "VPN отключён · Kill Switch продолжает блокировку" : "VPN отключён")
    }

    func armKillSwitch() async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/killswitch/arm", payload: [:], allowElevation: true)
        }, successNotice: "Kill Switch включён")
    }

    func disarmKillSwitch() async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/killswitch/disarm", payload: [:])
        }, successNotice: "Kill Switch выключен")
    }

    func saveConfig(
        excludedApps: [String]? = nil,
        killSwitchEnabled: Bool? = nil,
        killSwitchApps: [String]? = nil,
        strictGlobal: Bool? = nil,
        terminateOnDrop: Bool? = nil,
        verifyIP: Bool? = nil,
        directDomains: [String]? = nil
    ) async {
        var payload: [String: Any] = [:]
        if let excludedApps { payload["excluded_apps"] = excludedApps }
        if let killSwitchEnabled { payload["kill_switch_enabled"] = killSwitchEnabled }
        if let killSwitchApps { payload["kill_switch_apps"] = killSwitchApps }
        if let strictGlobal { payload["kill_switch_strict_global"] = strictGlobal }
        if let terminateOnDrop { payload["kill_switch_terminate_on_drop"] = terminateOnDrop }
        if let verifyIP { payload["kill_switch_verify_ip"] = verifyIP }
        if let directDomains { payload["direct_domains"] = directDomains }
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/config", payload: payload)
        }, successNotice: "Настройки сохранены")
    }

    func importSubscription(name: String, input: String) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/subscriptions/import", payload: ["name": name, "input": input])
        }, successNotice: "Импорт выполнен")
    }

    func selectNode(source: Int, node: Int) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/subscriptions/select", payload: ["source": source, "node": node])
        })
    }

    func refreshSource(source: Int) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/subscriptions/refresh", payload: ["source": source])
        }, successNotice: "Подписка обновлена")
    }

    func deleteSource(source: Int) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/subscriptions/delete", payload: ["source": source])
        }, successNotice: "Источник удалён")
    }

    func saveServer(id: String, name: String, host: String, port: Int, user: String, keyPath: String, password: String) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/servers/save", payload: [
                "id": id,
                "name": name,
                "host": host,
                "port": port,
                "user": user,
                "key_path": keyPath,
                "password": password,
            ])
        }, successNotice: "Сервер сохранён")
    }

    func selectServer(id: String) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/servers/select", payload: ["id": id])
        })
    }

    func deleteServer(id: String) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/servers/delete", payload: ["id": id])
        }, successNotice: "Сервер удалён")
    }

    func forgetServerPin(id: String) async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/servers/forget-pin", payload: ["id": id])
        }, successNotice: "Отпечаток SSH сброшен")
    }

    func probeFingerprint(id: String) async throws -> (fingerprint: String, pinned: String) {
        let data = try await performJSON(method: "POST", path: "/api/servers/probe-fingerprint", payload: ["id": id])
        struct Resp: Codable { var fingerprint: String; var pinned: String? }
        let res = try JSONDecoder().decode(Resp.self, from: data)
        return (res.fingerprint, res.pinned ?? "")
    }

    func runServerAction(id: String, action: String, trustFingerprint: String = "") async {
        await runMutation({
            try await self.performJSON(method: "POST", path: "/api/servers/action", payload: [
                "id": id,
                "action": action,
                "trust_fingerprint": trustFingerprint,
            ])
        }, successNotice: "Команда \(action) выполнена")
    }

    func exportDiagnostics() async {
        busy = true
        defer { busy = false }
        do {
            let data = try await performJSON(method: "POST", path: "/api/diagnostics/export", payload: [:])
            struct Resp: Codable { var path: String }
            let resp = try JSONDecoder().decode(Resp.self, from: data)
            bannerMessage = "Диагностика сохранена: \(resp.path)"
            bannerIsError = false
        } catch {
            bannerMessage = error.localizedDescription
            bannerIsError = true
        }
    }
}
