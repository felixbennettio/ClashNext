mod dashboard;
mod profile;
mod service;

use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{env, error::Error, io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str =
    "clashnext-linux [--profile PATH] [--listen 127.0.0.1:PORT] [--headless] [--dark]";

fn main() -> Result<(), Box<dyn Error>> {
    let mut path = None;
    let mut addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut headless = false;
    let mut dark = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--headless") => headless = true,
            Some("--dark") => dark = true,
            Some("--profile") => path = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            Some("--listen") => addr = args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?.parse()?,
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => return Err(USAGE.into()),
        }
    }
    let (format, bytes) = match path.as_deref() {
        Some(path) => (profile::format(path), profile::read(path)?),
        None => ("clash", profile::DEFAULT.to_vec()),
    };
    let ir = profile::parse(format, &bytes)?;
    let executor = tokio::runtime::Runtime::new()?;
    let (runtime, server) = executor.block_on(async {
        let runtime = ProxyRuntime::from_profile(&ir)
            .map_err(|_| io::Error::other("Unsupported runtime profile"))?;
        let server =
            MixedServer::bind_runtime(addr, Arc::clone(&runtime), Limits::default()).await?;
        Ok::<_, io::Error>((runtime, server))
    })?;
    if headless {
        executor.block_on(async {
            let mut term = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            let sample = runtime.snapshot_v2_typed(false);
            // Only startup fields belong in the journal; omit profile and session details.
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": sample.schema_version,
                    "origin": sample.origin,
                    "mode": sample.mode,
                    "takeover": sample.takeover,
                })
            );
            server
                .serve(async move {
                    tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
                })
                .await
        })?;
    } else {
        executor.spawn(async move {
            if let Err(err) = server.serve(std::future::pending()).await {
                eprintln!("Proxy listener stopped: {err}");
                std::process::exit(1);
            }
        });
        dashboard::run(runtime, path, dark)?;
    }
    Ok(())
}
