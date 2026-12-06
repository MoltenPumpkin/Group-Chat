//! `gc-server` – a headless, dedicated GroupChat community server.
//!
//! ```text
//! gc-server init --dir ./my-server --name "My Community" --public-addr chat.example.org:7800
//! gc-server run  --dir ./my-server --listen 0.0.0.0:7800
//! ```

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use gc_core::codes::ServerInvite;
use gc_core::crypto::{default_transport_suites, message_cipher, message_ciphers, DEFAULT_MESSAGE_CIPHER};
use gc_core::server::{create_server, load_server, server_exists, start_server};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "gc-server", version, about = "Dedicated GroupChat community server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new server and print its invite code.
    Init {
        /// Directory holding the server's identity and state.
        #[arg(long, default_value = "./gc-server-data")]
        dir: PathBuf,
        /// Community name shown to members.
        #[arg(long)]
        name: String,
        /// Address members will connect to (host:port), embedded in the invite.
        #[arg(long)]
        public_addr: String,
        /// Message cipher members will use for content.
        #[arg(long, default_value = DEFAULT_MESSAGE_CIPHER)]
        cipher: String,
    },
    /// Run the server.
    Run {
        #[arg(long, default_value = "./gc-server-data")]
        dir: PathBuf,
        #[arg(long, default_value = "0.0.0.0:7800")]
        listen: std::net::SocketAddr,
        /// Restrict transport suites (comma separated ids, preference order).
        #[arg(long, value_delimiter = ',')]
        suites: Option<Vec<String>>,
    },
    /// Show server information.
    Info {
        #[arg(long, default_value = "./gc-server-data")]
        dir: PathBuf,
    },
    /// List available encryption algorithms.
    Algorithms,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match Cli::parse().cmd {
        Cmd::Init { dir, name, public_addr, cipher } => {
            message_cipher(&cipher)?;
            let token = gc_core::util::random_bytes::<16>();
            let identity = create_server(&dir, &name, &token)?;
            let invite = ServerInvite {
                name: gc_core::util::sanitize_name(&name),
                addr: public_addr,
                server_id: identity.user_id(),
                join_token: token,
                content_key: gc_core::util::random_bytes::<32>(),
                cipher,
            };
            println!("Server created in {}", dir.display());
            println!("Server fingerprint: {}", identity.user_id().fingerprint());
            println!();
            println!("INVITE CODE (share only with people you want in the community):");
            println!();
            println!("{}", invite.encode());
            println!();
            println!("IMPORTANT: the invite contains the community's end-to-end content key.");
            println!("It is NOT stored on this server (so the server can never read messages).");
            println!("Save it somewhere safe – it cannot be recovered. The first person to");
            println!("join with it becomes the server owner.");
        }
        Cmd::Run { dir, listen, suites } => {
            if !server_exists(&dir) {
                bail!("no server in {} – run `gc-server init` first", dir.display());
            }
            let suites = suites.unwrap_or_else(default_transport_suites);
            let handle = start_server(dir, listen, suites).await?;
            println!("Server {} listening on {}", handle.server_id.fingerprint(), handle.local_addr);
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    println!("shutting down…");
                    handle.shutdown().await;
                }
            }
        }
        Cmd::Info { dir } => {
            let (identity, state) = load_server(&dir)?;
            println!("name:        {}", state.name);
            println!("fingerprint: {}", identity.user_id().fingerprint());
            println!("owner:       {}", state.owner.map(|o| o.fingerprint()).unwrap_or("(none yet)".into()));
            println!("members:     {}", state.members.len());
            println!("channels:    {}", state.channels.iter().map(|c| format!("#{}", c.name)).collect::<Vec<_>>().join(" "));
        }
        Cmd::Algorithms => {
            println!("Transport suites:");
            for s in gc_core::crypto::TRANSPORT_SUITES {
                println!("  {:40} {}", s.id, s.description);
            }
            println!("Message ciphers:");
            for c in message_ciphers() {
                println!("  {:40} {}", c.id(), c.description());
            }
        }
    }
    Ok(())
}
