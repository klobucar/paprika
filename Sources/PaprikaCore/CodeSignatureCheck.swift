import Foundation
import Security

/// Defense-in-depth check that the running binary carries a proper
/// code-signing team identifier. Ad-hoc signed binaries (`codesign
/// --sign -`) have no team ID, and the Secure Enclave will refuse
/// to create or access keys for them with `errSecMissingEntitlement`
/// (-34018) — a cryptic error deep in the sign path. Failing fast at
/// startup with a clear message beats that by a wide margin.
public enum CodeSignatureCheck {
    public enum Problem: Error, CustomStringConvertible {
        case selfInspectionFailed(OSStatus)
        case signingInfoFailed(OSStatus)
        case missingTeamIdentifier
        case unsafeSessionBuild

        public var description: String {
            switch self {
            case .selfInspectionFailed(let s):
                return "SecCodeCopySelf failed (OSStatus \(s))"
            case .signingInfoFailed(let s):
                return "SecCodeCopySigningInformation failed (OSStatus \(s))"
            case .unsafeSessionBuild:
                return "Timed approvals require a signed build without com.apple.security.get-task-allow. See docs/building.md."
            case .missingTeamIdentifier:
                return """
                    This paprika binary has no code-signing team identifier.
                    Secure Enclave operations require a binary signed with a
                    proper Apple Development or Developer ID certificate — an
                    ad-hoc signature (`codesign --sign -`) will not work.

                    Follow docs/building.md and run paprika from the signed app bundle.
                    """
            }
        }
    }

    /// Returns the current process's team identifier, or throws a
    /// Problem describing why it couldn't be determined / is missing.
    @discardableResult
    public static func requireTeamIdentifier() throws -> String {
        let info = try signingInformation()
        guard let team = info[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else {
            throw Problem.missingTeamIdentifier
        }
        return team
    }

    /// A debug build can still use one-shot approvals. Never retain
    /// authentication if we cannot establish the binary's entitlements.
    static let permitsSigningSessions = permitsSessions(in: try? signingInformation())

    package static var sessionSettingsNote: String? {
        settingsNote(permitted: permitsSigningSessions)
    }

    static func settingsNote(permitted: Bool) -> String? {
        guard !permitted else { return nil }
        return "This build cannot use timed approvals. The limits below are saved settings only."
    }

    static func permitsSessions(in info: [String: Any]?) -> Bool {
        guard let info, let team = info[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty,
              let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] else {
            return false
        }
        guard let value = entitlements["com.apple.security.get-task-allow"] else { return true }
        return (value as? Bool) == false
    }

    private static func signingInformation() throws -> [String: Any] {
        var codeRef: SecCode?
        let copyStatus = SecCodeCopySelf([], &codeRef)
        guard copyStatus == errSecSuccess, let code = codeRef else {
            throw Problem.selfInspectionFailed(copyStatus)
        }

        // SecCodeCopySigningInformation takes SecStaticCode, which
        // SecCode is a refinement of. Unsafe-cast across the CF type
        // hierarchy is the idiomatic way to bridge.
        let staticCode = unsafeBitCast(code, to: SecStaticCode.self)
        var infoRef: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef)
        guard infoStatus == errSecSuccess, let info = infoRef as? [String: Any] else {
            throw Problem.signingInfoFailed(infoStatus)
        }

        return info
    }
}
