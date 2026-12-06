// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loopback endpoints for the Snell v5 Python CI fixture.
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer};
use std::{env, error::Error, fs, net::Ipv4Addr, sync::Arc};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let bind = (Ipv4Addr::LOCALHOST, 0).into();
    match args.as_slice() {
        [mode, cert, key, nonce] if mode == "server" => {
            let cert = CertificateDer::from_pem_file(cert)?;
            let key = PrivatePkcs8KeyDer::from_pem_file(key)?;
            let config = ServerConfig::with_single_cert(vec![cert], key.into())?;
            let endpoint = Endpoint::server(config, bind)?;
            println!("listening {}", endpoint.local_addr()?);
            let connection = endpoint.accept().await.ok_or("endpoint closed")?.await?;
            let remote = connection.remote_address();
            assert_eq!(remote.ip(), Ipv4Addr::LOCALHOST);
            let (mut send, mut recv) = connection.accept_bi().await?;
            let request = recv.read_to_end(256).await?;
            assert_eq!(request, format!("ping {nonce}").as_bytes());
            send.write_all(format!("pong {nonce}").as_bytes()).await?;
            send.finish()?;
            println!("served {nonce} from {remote}");
            // Keep the target bound while the parent checks OpenSnell's UDP socket.
            std::future::pending::<()>().await;
        }
        [mode, ca, name, adapter_port, nonce] if mode == "client" => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(fs::read(ca)?))?;
            let mut endpoint = Endpoint::client(bind)?;
            let config = ClientConfig::with_root_certificates(Arc::new(roots))?;
            endpoint.set_default_client_config(config);
            let adapter = (Ipv4Addr::LOCALHOST, adapter_port.parse::<u16>()?).into();
            let connection = endpoint.connect(adapter, name)?.await?;
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(format!("ping {nonce}").as_bytes()).await?;
            send.finish()?;
            let response = recv.read_to_end(256).await?;
            assert_eq!(response, format!("pong {nonce}").as_bytes());
            connection.close(0u8.into(), b"done");
            endpoint.wait_idle().await;
        }
        _ => {
            return Err(
                "expected server CERT KEY NONCE or client CA DNS_NAME ADAPTER_PORT NONCE".into(),
            )
        }
    }
    Ok(())
}
