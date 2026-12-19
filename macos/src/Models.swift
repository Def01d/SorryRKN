import Foundation

struct AppConfig: Codable, Equatable {
    var vpnMode: Bool?
    var directDomains: [String]?
    var excludedApps: [String]?
    var killSwitchEnabled: Bool?
    var killSwitchApps: [String]?
    var killSwitchStrictGlobal: Bool?
    var killSwitchTerminateOnDrop: Bool?
    var killSwitchVerifyIP: Bool?

    enum CodingKeys: String, CodingKey {
        case vpnMode = "vpn_mode"
        case directDomains = "direct_domains"
        case excludedApps = "excluded_apps"
        case killSwitchEnabled = "kill_switch_enabled"
        case killSwitchApps = "kill_switch_apps"
        case killSwitchStrictGlobal = "kill_switch_strict_global"
        case killSwitchTerminateOnDrop = "kill_switch_terminate_on_drop"
        case killSwitchVerifyIP = "kill_switch_verify_ip"
    }

    var safeExcludedApps: [String] { excludedApps ?? [] }
    var safeKillSwitchApps: [String] { killSwitchApps ?? [] }
    var safeDirectDomains: [String] { directDomains ?? [] }
    var verifyIPEnabled: Bool { killSwitchVerifyIP ?? true }
}

struct TunnelStatus: Codable, Equatable {
    var state: String
    var vpnConnected: Bool
    var guardActive: Bool
    var pfActive: Bool
    var activeProfile: String?
    var realIP: String?
    var vpnExitIP: String?
    var interfaceName: String?
    var lastError: String?
    var logs: [String]?

    enum CodingKeys: String, CodingKey {
        case state
        case vpnConnected = "vpn_connected"
        case guardActive = "guard_active"
        case pfActive = "pf_active"
        case activeProfile = "active_profile"
        case realIP = "real_ip"
        case vpnExitIP = "vpn_exit_ip"
        case interfaceName = "interface_name"
        case lastError = "last_error"
        case logs
    }

    static let empty = TunnelStatus(
        state: "off",
        vpnConnected: false,
        guardActive: false,
        pfActive: false,
        activeProfile: nil,
        realIP: nil,
        vpnExitIP: nil,
        interfaceName: nil,
        lastError: nil,
        logs: nil
    )
}

struct TunnelProfile: Codable, Equatable, Identifiable {
    var Name: String
    var ProtocolName: String
    var Link: String

    var id: String { "\(Name)|\(Link)" }

    enum CodingKeys: String, CodingKey {
        case Name
        case ProtocolName = "Protocol"
        case Link
    }
}

struct VaultSource: Codable, Equatable, Identifiable {
    var ManagedID: String?
    var Name: String
    var URL: String?
    var Profiles: [TunnelProfile]?

    var id: String { "\(ManagedID ?? "")|\(Name)|\(URL ?? "")" }
    var safeProfiles: [TunnelProfile] { Profiles ?? [] }
}

struct VaultLibrary: Codable, Equatable {
    var Sources: [VaultSource]?
    var SelectedSource: Int
    var SelectedNode: Int

    var safeSources: [VaultSource] { Sources ?? [] }

    var activeProfile: TunnelProfile? {
        guard SelectedSource >= 0, SelectedSource < safeSources.count else { return nil }
        let profs = safeSources[SelectedSource].safeProfiles
        guard SelectedNode >= 0, SelectedNode < profs.count else { return nil }
        return profs[SelectedNode]
    }
}

struct SavedServer: Codable, Equatable, Identifiable {
    var id: String
    var name: String
    var host: String
    var port: Int
    var user: String
    var keyPath: String?
    var hasPassword: Bool?
    var fleet: [String: String]?
    var nodes: [String: String]?
    var publicSocks: String?
    var publicTelegram: String?

    enum CodingKeys: String, CodingKey {
        case id, name, host, port, user
        case keyPath = "key_path"
        case hasPassword = "has_password"
        case fleet, nodes
        case publicSocks = "public_socks"
        case publicTelegram = "public_telegram"
    }
}

struct ProtocolSpec: Codable, Equatable, Identifiable {
    var key: String
    var title: String
    var summary: String
    var id: String { key }
}

struct MacAppItem: Codable, Equatable, Identifiable {
    var name: String
    var bundleID: String?
    var bundlePath: String?
    var executablePath: String?
    var entry: String
    var running: Bool
    var system: Bool

    var id: String { entry.lowercased() }

    enum CodingKeys: String, CodingKey {
        case name
        case bundleID = "bundle_id"
        case bundlePath = "bundle_path"
        case executablePath = "executable_path"
        case entry, running, system
    }
}

struct StateSnapshot: Codable {
    var version: String
    var coreVersion: String
    var daemonRunning: Bool
    var config: AppConfig
    var tunnel: TunnelStatus
    var vault: VaultLibrary
    var activeServerID: String?
    var servers: [SavedServer]?
    var protocols: [ProtocolSpec]?
    var logs: [String]?
    var error: String?
    var needsElevation: Bool?

    enum CodingKeys: String, CodingKey {
        case version
        case coreVersion = "core_version"
        case daemonRunning = "daemon_running"
        case config, tunnel, vault
        case activeServerID = "active_server_id"
        case servers, protocols, logs, error
        case needsElevation = "needs_elevation"
    }

    static let initial = StateSnapshot(
        version: "1.1.0",
        coreVersion: "1.9.4",
        daemonRunning: false,
        config: AppConfig(),
        tunnel: .empty,
        vault: VaultLibrary(Sources: [], SelectedSource: 0, SelectedNode: 0),
        activeServerID: nil,
        servers: [],
        protocols: [],
        logs: [],
        error: nil,
        needsElevation: nil
    )
}
