# rustls for ShadowTLS v3 and REALITY

This directory contains the build sources from the [rustls 0.23.48 release](https://crates.io/crates/rustls/0.23.48). The release archive SHA-256 is `86c8de8f13bac4bb046743409c751e2343621c0293a805c143ede57c5c95c3f8`. The upstream licenses are included here.

The local patch signs the 32-byte legacy session ID in the initial TLS 1.3 ClientHello, before rustls hashes and transmits that message. The callback requires fresh TLS 1.3 over TCP and leaves certificate and transcript verification in rustls. The ShadowTLS carrier supplies the signer and uses the `ring` provider.

The REALITY hook seals the full session ID using the active X25519 share before transcript ingestion. It requires fresh TLS 1.3 and rejects HelloRetryRequest. The dataplane authenticates the temporary Ed25519 certificate and rustls checks TLS CertificateVerify and Finished.

When upgrading rustls, verify the new release archive, reapply the patches under `src/client`, `src/crypto`, and `src/msgs`, and run the ShadowTLS and REALITY peer tests. The parent workspace uses registry rustls for ordinary TLS and QUIC.
