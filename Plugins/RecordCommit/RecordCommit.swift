import PackagePlugin

/// Writes the commit a build comes from into a source file, so the
/// binary can say which build it is. See `BuildVersion`.
///
/// It runs before every build. A build outside a Git checkout, such as
/// one from a source archive, records plain "dev".
@main
struct RecordCommit: BuildToolPlugin {
    func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] {
        let output = context.pluginWorkDirectory.appending("Generated")
        return [.prebuildCommand(
            displayName: "Record the commit this build comes from",
            executable: Path("/bin/sh"),
            arguments: ["-c", Self.script, "record-commit", context.package.directory.string, output.string],
            outputFilesDirectory: output)]
    }

    /// $1 is the package, $2 the directory to write into. Nothing here
    /// writes to the repository: GIT_OPTIONAL_LOCKS keeps `git status`
    /// from refreshing the index.
    private static let script = #"""
        version=dev
        if cd "$1" 2>/dev/null &&
            commit=$(GIT_OPTIONAL_LOCKS=0 /usr/bin/git rev-parse --short HEAD 2>/dev/null) &&
            [ -n "$commit" ]; then
            version="dev-$commit"
            changed=$(GIT_OPTIONAL_LOCKS=0 /usr/bin/git status --porcelain --untracked-files=no 2>/dev/null | head -n 1)
            [ -z "$changed" ] || version="$version-dirty"
        fi
        mkdir -p "$2" || exit 1
        file="$2/RecordedVersion.swift"
        text="// Written before each build by the RecordCommit plugin.
        let recordedVersion = \"$version\""
        # Leave the file alone when nothing changed, so nothing recompiles.
        if [ ! -f "$file" ] || [ "$(cat "$file")" != "$text" ]; then
            printf '%s\n' "$text" > "$file"
        fi
        """#
}
