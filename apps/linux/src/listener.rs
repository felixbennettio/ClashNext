use cn_dataplane::{runtime::ProxyRuntime, Limits, MixedServer};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::{mpsc, watch};

pub struct Listener {
    pub commands: mpsc::Sender<bool>,
    pub state: watch::Receiver<Result<Option<SocketAddr>, String>>,
}

impl Listener {
    pub fn new(
        executor: &tokio::runtime::Runtime,
        first: MixedServer,
        runtime: Arc<ProxyRuntime>,
    ) -> std::io::Result<Self> {
        let addr = first.local_addr()?;
        let (commands, mut rx) = mpsc::channel(1);
        let (tx, state) = watch::channel(Ok(Some(addr)));
        executor.spawn(async move {
            let mut next = Some(first);
            loop {
                if let Some(server) = next.take() {
                    let _ = tx.send(Ok(Some(addr)));
                    let result = server
                        .serve(async { while rx.recv().await == Some(true) {} })
                        .await;
                    let _ = tx.send(result.map(|_| None).map_err(|e| e.to_string()));
                }
                match rx.recv().await {
                    Some(true) => {
                        match MixedServer::bind_runtime(addr, runtime.clone(), Limits::default())
                            .await
                        {
                            Ok(server) => next = Some(server),
                            Err(e) => {
                                let _ = tx.send(Err(e.to_string()));
                            }
                        }
                    }
                    Some(false) => {}
                    None => break,
                }
            }
        });
        Ok(Self { commands, state })
    }
}
