use clap::{Args, Subcommand};
use cn_sync::backend::{LocalVaultStore, WebDavAuth, WebDavClient, WebDavEtag, WebDavWrite};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Encrypt locally and conditionally update an object in the user's WebDAV collection.
    Push {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        input: PathBuf,
        #[arg(
            long,
            required_unless_present = "if_match_hex",
            conflicts_with = "if_match_hex"
        )]
        create: bool,
        /// Opaque remote ETag encoded by a previous operation.
        #[arg(long)]
        if_match_hex: Option<String>,
    },
    /// Download, authenticate and atomically restore into a local encrypted CNS1 vault.
    Restore {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        local_vault: PathBuf,
        /// Required local SHA-256, or an empty value if the local vault must not exist.
        #[arg(long)]
        local_revision: String,
    },
}

#[derive(Args)]
pub(crate) struct Connection {
    /// HTTPS URL of the one backup object (not a collection and no user info).
    #[arg(long)]
    target: String,
    #[arg(long)]
    password_file: PathBuf,
    /// Optional private JSON file containing Basic or Bearer HTTP credentials.
    #[arg(long)]
    credentials_file: Option<PathBuf>,
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Credentials {
    Basic { username: String, password: String },
    Bearer { token: String },
}

impl Connection {
    fn open(self) -> Result<(WebDavClient, Vec<u8>), String> {
        let password = super::read_password_file(&self.password_file)?;
        let auth = match self.credentials_file {
            Some(path) => {
                let bytes = super::read_bounded_bytes(&path, 16 * 1024)?;
                let credentials = serde_json::from_slice(&bytes)
                    .map_err(|_| "invalid WebDAV credentials file")?;
                let auth = match credentials {
                    Credentials::Basic { username, password } => {
                        WebDavAuth::basic(&username, &password)
                    }
                    Credentials::Bearer { token } => WebDavAuth::bearer(&token),
                };
                Some(auth.map_err(|e| e.to_string())?)
            }
            None => None,
        };
        let roots = super::load_root_store(self.tls_ca_cert.as_deref())?;
        let client =
            WebDavClient::with_roots(&self.target, auth, roots).map_err(|e| e.to_string())?;
        Ok((client, password))
    }
}

pub(crate) fn run(action: Action) -> Result<Value, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    match action {
        Action::Push {
            connection,
            input,
            create,
            if_match_hex,
        } => {
            let (client, password) = connection.open()?;
            let plaintext = super::read_bounded_bytes(&input, cn_sync::MAX_PLAINTEXT_LEN as u64)?;
            let etag = if create {
                None
            } else {
                let raw =
                    if_match_hex.ok_or("conditional upload requires --create or --if-match-hex")?;
                let bytes = hex::decode(raw).map_err(|_| "invalid ETag encoding")?;
                Some(WebDavEtag::from_bytes(&bytes).ok_or("expected a strong ETag")?)
            };
            let precondition = etag
                .as_ref()
                .map_or(WebDavWrite::Create, WebDavWrite::Update);
            let revision = runtime
                .block_on(client.push_plaintext(&plaintext, &password, precondition))
                .map_err(|e| e.to_string())?;
            Ok(json!({"etag_hex":hex::encode(revision.as_bytes())}))
        }
        Action::Restore {
            connection,
            local_vault,
            local_revision,
        } => {
            let (client, password) = connection.open()?;
            let store = LocalVaultStore::new(local_vault);
            let (local, remote) = runtime
                .block_on(client.restore_to(&store, &password, &local_revision))
                .map_err(|e| e.to_string())?;
            Ok(json!({"etag_hex":hex::encode(remote.as_bytes()),"sha256":local}))
        }
    }
}
