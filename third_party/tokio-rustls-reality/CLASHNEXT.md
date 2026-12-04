# Tokio TLS adapter for REALITY

The source is from [tokio-rustls 0.26.4](https://github.com/rustls/tokio-rustls/tree/0c14e1496ef50adade4ac7c7d1f0270dfb3cdda5). The Rust files and license texts match that release. `Cargo.toml` renames the package and points its rustls dependency at the in-tree fork with the REALITY ClientHello hook. The workspace enables the `ring` provider.

When upgrading, verify the release source, apply the same manifest changes, and run the REALITY peer and CLI checks.
