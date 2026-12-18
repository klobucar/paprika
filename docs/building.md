# Build and sign the app

Paprika is currently distributed as source. This page covers building the release binary and signing it as `Paprika.app` with your own developer identity. When you're done, go back to the README to [start the agent](../README.md#start-the-agent).

Before you begin, you'll need all three of the following.

- A Mac with a Secure Enclave and Touch ID, running macOS 14 or later
- Xcode 26 or later
- A paid Apple Developer membership to sign the app

1. Build the release binary.

   ```sh
   git clone --recurse-submodules https://github.com/klobucar/paprika.git
   cd paprika
   swift build -c release
   ```

   The ML-DSA-44 code is [mldsa-native](https://github.com/pq-code-package/mldsa-native), a git submodule in `Sources/CMLDSA44` pinned to a release. If you cloned without `--recurse-submodules`, run `git submodule update --init` before building.

2. Create a throwaway macOS app in Xcode with the bundle identifier `com.paprika.agent`. Select your development team, enable Keychain Sharing, and build the app (⌘B). Look for the generated development provisioning profile in `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`.

3. Put `.build/release/paprika` in `Paprika.app/Contents/MacOS/`. In `Contents/Info.plist`, set `CFBundleExecutable` to `paprika`, `CFBundleIdentifier` to `com.paprika.agent`, and `CFBundlePackageType` to `APPL`. Copy the provisioning profile to `Contents/embedded.provisionprofile`.

4. Create a `local-entitlements.plist` that matches the profile. Use your team ID for `com.apple.developer.team-identifier` and `TEAMID.com.paprika.agent` for both `com.apple.application-identifier` and the entry in the `keychain-access-groups` array. Set `com.apple.security.get-task-allow` to true for the development build. Substitute your signing identity below.

   ```sh
   codesign --force --sign "Apple Development: YOUR NAME" \
     --entitlements local-entitlements.plist --options runtime --timestamp Paprika.app
   ./Paprika.app/Contents/MacOS/paprika --help
   ```

macOS uses the profile to authorize the keychain access group. The development build runs on Macs covered by the profile.
