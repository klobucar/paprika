/// Which build this is.
///
/// Releases aren't numbered yet, so a build is named after the commit it
/// was built from: "dev-0af2ed3". "-dirty" follows when files in the
/// working tree had uncommitted changes, and a build made outside a Git
/// checkout is plain "dev".
public enum BuildVersion {
    /// `recordedVersion` is written before each build by the RecordCommit
    /// plugin.
    public static let current: String = recordedVersion
}
