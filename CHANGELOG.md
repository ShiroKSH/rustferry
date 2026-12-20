# Changelog

All notable changes to this project will be documented in this file.

## [0.1.4] - Unreleased

## [0.1.3] - 2026-12-20

RustFerry 0.1.3 removes four legacy mobile workflows from the public repository. Existing projects keep their generated GitHub workflows. Install with Rust 1.92 or newer using `cargo install cargo-ferry --version 0.1.3 --locked`.

### Changes

- Remove the public iPhone signing job and the Linux and Windows acceptance jobs that loaded SSH keys and changed Git push settings.
- Retire the Android beta build triggered by a pull request branch name. The read-only platform workflow continues to verify Android APKs and iOS Simulator bundles.
- Add regression tests for checkout revisions, secret access, SSH agent use and workflow permissions in public builds.

### Packages on crates.io

The CLI and runtime are [`cargo-ferry`](https://crates.io/crates/cargo-ferry/0.1.3) and [`rustferry`](https://crates.io/crates/rustferry/0.1.3). The matching libraries are [`rustferry-core`](https://crates.io/crates/rustferry-core/0.1.3), [`rustferry-codegen`](https://crates.io/crates/rustferry-codegen/0.1.3), [`rustferry-android`](https://crates.io/crates/rustferry-android/0.1.3), [`rustferry-apple`](https://crates.io/crates/rustferry-apple/0.1.3), [`rustferry-remote`](https://crates.io/crates/rustferry-remote/0.1.3), [`rustferry-github`](https://crates.io/crates/rustferry-github/0.1.3), and [`rustferry-ssh`](https://crates.io/crates/rustferry-ssh/0.1.3).

### Platform coverage

Artifact checks cover a signed and aligned arm64 Android APK and iOS Simulator app and extension bundles. Earlier device testing covered one Calculator APK on Android. Android emulator, iOS Simulator and physical iPhone runtime, general device deployment, and a development-signed remote IPA remain unverified.

### Slint licensing and attribution

[![Made with Slint](https://slint.dev/logo/MadeWithSlint-logo-light.svg)](https://slint.dev/)

The default UI uses Slint. Publishers using its Royalty-Free License must provide the AboutSlint widget in an accessible About dialog or splash screen, or display the official badge on a public application or download page. GPLv3 and commercial licensing are also available. See [Slint licensing](https://slint.dev/pricing.html).

## [0.1.2] - 2026-12-20

RustFerry 0.1.2 fixes five security advisories in the VS Code packaging tools. CLI commands and runtime behavior are unchanged. Install with Rust 1.92 or newer using `cargo install cargo-ferry --version 0.1.2 --locked`.

### Changes

- Update the VS Code packager to remove vulnerable versions of glob, minimatch and css-what from the development dependencies.
- Use Node.js 24 to build VSIX packages and keep the extension compatible with VS Code 1.100.
- Refresh the license inventory for the smaller set of development dependencies.

### Packages on crates.io

The CLI and runtime are [`cargo-ferry`](https://crates.io/crates/cargo-ferry/0.1.2) and [`rustferry`](https://crates.io/crates/rustferry/0.1.2). The matching libraries are [`rustferry-core`](https://crates.io/crates/rustferry-core/0.1.2), [`rustferry-codegen`](https://crates.io/crates/rustferry-codegen/0.1.2), [`rustferry-android`](https://crates.io/crates/rustferry-android/0.1.2), [`rustferry-apple`](https://crates.io/crates/rustferry-apple/0.1.2), [`rustferry-remote`](https://crates.io/crates/rustferry-remote/0.1.2), [`rustferry-github`](https://crates.io/crates/rustferry-github/0.1.2), and [`rustferry-ssh`](https://crates.io/crates/rustferry-ssh/0.1.2).

### Platform coverage

Artifact checks cover a signed and aligned arm64 Android APK and iOS Simulator app and extension bundles. Earlier device testing covered one Calculator APK on Android. Android emulator, iOS Simulator and physical iPhone runtime, general device deployment, and a development-signed remote IPA remain unverified.

### Slint licensing and attribution

[![Made with Slint](https://slint.dev/logo/MadeWithSlint-logo-light.svg)](https://slint.dev/)

The default UI uses Slint. Publishers using its Royalty-Free License must provide the AboutSlint widget in an accessible About dialog or splash screen, or display the official badge on a public application or download page. GPLv3 and commercial licensing are also available. See [Slint licensing](https://slint.dev/pricing.html).

## [0.1.1] - 2026-12-20

RustFerry 0.1.1 is the first stable CLI release. It requires Rust 1.92 or newer. Install it with `cargo install cargo-ferry --locked` or pin this release with `cargo install cargo-ferry --version 0.1.1 --locked`.

### Changes

- Update the locked dependencies for the CLI and all seven examples to address RustSec advisories and remove yanked versions.
- Use zip 9 for Android and iOS archives. Propagate file name decoding errors and reject control characters in APK entry names.
- Preserve Unix permissions when writing source bundles on Windows so that a bundle can pass verification on any supported host.
- Support the UCRT64 layout in Git for Windows 2.56 while retaining support for older MinGW64 installations.
- Update the VS Code test and lint tools and their locked dependencies.
- Sharpen the project, package, documentation, and VS Code descriptions and discovery metadata.

### Packages on crates.io

The CLI and runtime are [`cargo-ferry`](https://crates.io/crates/cargo-ferry/0.1.1) and [`rustferry`](https://crates.io/crates/rustferry/0.1.1). The matching libraries are [`rustferry-core`](https://crates.io/crates/rustferry-core/0.1.1), [`rustferry-codegen`](https://crates.io/crates/rustferry-codegen/0.1.1), [`rustferry-android`](https://crates.io/crates/rustferry-android/0.1.1), [`rustferry-apple`](https://crates.io/crates/rustferry-apple/0.1.1), [`rustferry-remote`](https://crates.io/crates/rustferry-remote/0.1.1), [`rustferry-github`](https://crates.io/crates/rustferry-github/0.1.1), and [`rustferry-ssh`](https://crates.io/crates/rustferry-ssh/0.1.1).

### Platform coverage

Artifact checks cover a signed and aligned arm64 Android APK and iOS Simulator app and extension bundles. Earlier device testing covered one Calculator APK on Android. Android emulator, iOS Simulator and physical iPhone runtime, general device deployment, and a development-signed remote IPA remain unverified.

### Slint licensing and attribution

[![Made with Slint](https://slint.dev/logo/MadeWithSlint-logo-light.svg)](https://slint.dev/)

The default UI uses Slint. Publishers using its Royalty-Free License must provide the AboutSlint widget in an accessible About dialog or splash screen, or display the official badge on a public application or download page. GPLv3 and commercial licensing are also available. See [Slint licensing](https://slint.dev/pricing.html).

## [0.1.0] - 2026-08-12

RustFerry 0.1.0 is a public pre-release.

- Record the GitHub-hosted Ubuntu Android source-beta acceptance for production source `ed45328d6fc375e81b20ab10c1014c4b8d224a85`, including the retained signed/aligned arm64 APK evidence and separate Cargo gates for later artifact, store, and test changes.
- Add private immutable remote-job history with bounded sanitized provider logs, fresh-process cancellation, exact and current-source retry lineage, and crash-safe complete-lineage pruning.
- Add explicit consent-bound public GitHub GitSnapshot builds for dirty projects with zero-write preview, create-only temporary refs, restart recovery, retained exact-source retry, and non-erasure warnings.
- Add managed artifact list/show/inspect/verify/reveal/remove commands with exact provenance, Windows retained-identity removal, replacement preservation, and durable idempotence.
- Extend IDE protocol v1 and the VS Code Remote Jobs view with cursor-paged logs, cancel/retry, artifact actions, snapshot preview/submit, and metadata-only signing readiness.
- Add an additive exact-input `workflow_dispatch` transport foundation while retaining Push as the compatible/default provider trigger; live dispatch still requires a wired provider consumer plus matching default-branch and dispatched-ref workflow definitions.
- Return a manifest-bound sanitized protected-signing log with every default GitHub development IPA, keep the exact five-file default transport, and add request-bound signed `.app`, reconstructed XCArchive, and main-application dSYM selection with independent client verification.
- Add a Rust-only Calculator example with tested arithmetic state transitions, an Android-ready Slint UI, and a user-confirmed physical Android launch and interaction.
- Load generated Android app libraries through the JVM before dispatching JNI callbacks from `NativeActivity`.
- Normalize safe Windows verbatim paths before invoking Cargo, `javac`, and D8 so local Android builds accept canonical project paths.
- Export the selected NDK under Cargo build-script aliases, including `ANDROID_NDK` required by Skia.
- Add the public Visual Studio Marketplace listing and marketplace icon for RustFerry for VS Code.
- Add bounded per-target GitHub manual signing for an application, Widget, and Live Activity with exact repeatable profile selection, canonical static protected secrets, complete target-graph binding, versioned multi-profile stdin transport, and legacy single-application compatibility.
- Add pinned SSH Mac endpoints and strict snapshot-session v1 with bounded source upload, ordered progress and cancellation, independently verified unsigned XCArchive transfer, receipt-gated publication, and zero-retention cleanup.
- Keep SSH snapshot builds explicitly unsigned-only; signing, IPA export, installation, and physical-device runtime remain unsupported and unvalidated.
- Add deterministic snapshot inspect/create/verify commands and make physical-device builds select the GitHub remote automatically on Linux and Windows when `--remote` is omitted.
- Harden remote build file-identity checks across Windows and macOS, create and verify Windows SSH config/operation objects with protected owner-bound ACLs, make provider-config replacement no-clobber, and bound GitHub CLI process cleanup.
- Add manual GitHub remote-signing setup with local Apple Development asset validation, secure bounded secret upload after confirmation, and signing-plan persistence only after remote verification.
- Add versioned remote-build contracts and a GitHub-hosted macOS physical-iPhone pipeline with exact-ref publication, unsigned archive validation, protected development signing, verified artifact download, cancellation, and cleanup.
- Establish the RustFerry workspace, strict configuration, atomic project templates, host-testable runtime, platform build foundations, documentation, and cross-platform CI.
- Add IDE protocol v1 and a packaged native VS Code extension with project creation, diagnostics, builds, artifacts, devices, install, run, and cancellable application-filtered log streaming.
- Add typed ADB, simctl, and devicectl discovery/deployment plus an official opt-in physical-iOS development-signing pipeline.
- Make generated projects registry-first with explicit registry, workspace, and local-path runtime sources and independent display names.
- Replace placeholder images with validated 1024px sources and deterministic Android density/iOS asset-catalog generation.
- Add package, license, VSIX, archive-safety, CI, and draft-release hardening.
- Validate the Rust-only workflow across Windows, Linux, and macOS CI, including generated starters, documentation, the VS Code extension, package archives, and the Android artifact pipeline.
- Keep Android emulator, iOS Simulator, physical-iPhone runtime, generalized physical-device install/run/log flows, live SSH compilation, and a development-signed remote IPA explicitly unvalidated in this release.

### Slint licensing and attribution

[![Made with Slint](https://slint.dev/logo/MadeWithSlint-logo-light.svg)](https://slint.dev/)

RustFerry's default generated UI uses Slint.

When distributing an application under the Slint Royalty-Free License,
the application publisher must satisfy Slint's attribution conditions:
either provide the AboutSlint widget in an accessible About dialog or
splash screen, or display the official Slint attribution badge on a
public application/download page.

Applications may instead use Slint under GPLv3 or an applicable
commercial license. RustFerry does not remove or replace the
application publisher's licensing obligations.
