# Platform-scoped CI

PRs and ordinary pushes to `main` build the affected targets using changed paths, not branch names. Native client paths affect that client only. Shared Rust crates, vendored code, the workspace toolchain, and cross-platform fixtures affect all consumers. Changes to `cn` also affect the desktop CLI tests, the Windows guard binary and the WireGuard jobs that build that binary.

The eight required check names stay unchanged. Android, Rust and Apple, Desktop CLI, and WireGuard register their normal checks; the lightweight `Required CI scope` job selects builds by Git diff. A non-applicable build is skipped without allocating its build runner. Do not use a workflow-level path filter for a required PR check: GitHub would leave it pending. Windows, Linux, and HarmonyOS native workflows use workflow-level path filters. Each workflow can still be run explicitly from Actions.

For a full test pre-release, select a single `main` SHA. If an Android, Windows, Linux or HarmonyOS native build did not run automatically at that SHA, dispatch that platform's native workflow on `main` before the branch advances. Dispatch the Apple and HAP distribution workflows for that same SHA. A skipped check or an older platform package cannot complete the release; the publisher verifies the commit, source job, artifact digest, and package evidence.
