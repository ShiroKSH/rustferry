# VS Code extension development

Use Node.js 24 to build and package the extension in `editors/vscode/`, as CI does. The esbuild bundle still targets Node.js 20 and VS Code 1.100. Mobile builds run through `cargo-ferry`.

The `minimatch` override applies only to `@vscode/vsce` 4.1.1, which requests the vulnerable 10.x series. When updating the packager, check `npm ls minimatch` and `npm audit` before removing the override.

```console
cargo build --locked -p cargo-ferry
cd editors/vscode
npm ci
npm run typecheck
npm run lint
npm test
npm run test:host
npm run perf
npm run package
npm run vsix:smoke
```

Set `RUSTFERRY_TEST_CLI` to an alternate real CLI; otherwise host and performance tests expect `../../target/debug/cargo-ferry`. Extension Host smoke uses isolated user/extension directories and checks both an ordinary Rust workspace that must remain inactive and a Ferry workspace that must activate, discover, validate, refresh views, and open its manifest.

Unit tests cover protocol framing, process bounds/cancellation, discovery, tasks, validation freshness, fix safety, and project input validation. The host smoke does not build, install, launch, or observe a mobile application.

For contributor use, `rustferry.developmentMode` may resolve the checkout's debug CLI. Keep it disabled for normal projects. See [VSIX packaging](../release/vsix.md) for the exact bundle boundary.
