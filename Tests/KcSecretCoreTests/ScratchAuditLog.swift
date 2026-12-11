import Foundation
@testable import KcSecretMacRuntime

extension AuditLogStore {
    /// A throwaway audit log, so tests never write to the owner's real audit file.
    static func scratch() -> AuditLogStore {
        AuditLogStore(fileURL: FileManager.default.temporaryDirectory
            .appendingPathComponent("remotesudo-audit-\(UUID().uuidString).json"))
    }
}
