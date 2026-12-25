// Copyright 2026 Roy Woods
use crate::api::{refuse_public_bind, router, ApiState};
use crate::demo::seed_demo;
use crate::error::ClinquiryError;
use crate::portal::{portal_router, PortalState};
use crate::service::Clinquiry;
use clap::{Parser, Subcommand};
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "clinquiry",
    about = "Clinquiry API and provider portal (research use only)"
)]
pub struct Cli {
    #[arg(
        long,
        env = "CLINQUIRY_DATABASE",
        default_value = "clinquiry.sqlite3",
        global = true
    )]
    pub database: String,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8083)]
        port: u16,
        #[arg(long)]
        tls_cert: Option<String>,
        #[arg(long)]
        tls_key: Option<String>,
        #[arg(long)]
        behind_tls_proxy: bool,
    },
    CreateToken {
        #[arg(long)]
        actor: String,
        #[arg(long, default_value = "read")]
        role: String,
    },
    RevokeToken {
        token_id: i64,
    },
    ListTokens,
    CreateUser {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "")]
        display_name: String,
        #[arg(long, default_value = "provider")]
        role: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        generate_password: bool,
    },
    SetPassword {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        generate_password: bool,
    },
    Grant {
        #[arg(long)]
        username: String,
        #[arg(long)]
        patient_id: i64,
        #[arg(long)]
        revoke: bool,
    },
    SeedDemo {
        #[arg(long)]
        admin: String,
    },
    ServePortal {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8084)]
        port: u16,
        #[arg(long)]
        tls_cert: Option<String>,
        #[arg(long)]
        tls_key: Option<String>,
        #[arg(long)]
        insecure_cookies: bool,
    },
    #[cfg(feature = "ai")]
    Ai {
        #[command(subcommand)]
        command: crate::ai::AiCommands,
    },
}

fn read_password(stdin: bool, generate: bool) -> Result<Option<String>, ClinquiryError> {
    if stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| ClinquiryError::Other(e.to_string()))?;
        return Ok(Some(line.trim_end_matches('\n').to_string()));
    }
    if generate {
        let mut raw = [0u8; 18];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
        return Ok(Some(base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            raw,
        )));
    }
    Ok(None)
}

fn portal_secret() -> Result<String, ClinquiryError> {
    if let Ok(path) = std::env::var("CLINQUIRY_PORTAL_SECRET_KEY_FILE") {
        return std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| ClinquiryError::Other(e.to_string()));
    }
    let value = std::env::var("CLINQUIRY_PORTAL_SECRET_KEY").unwrap_or_default();
    if value.is_empty() {
        return Err(ClinquiryError::bad(
            "set CLINQUIRY_PORTAL_SECRET_KEY_FILE or CLINQUIRY_PORTAL_SECRET_KEY (>= 32 chars)",
        ));
    }
    Ok(value)
}

pub async fn run(cli: Cli) -> i32 {
    match run_inner(cli).await {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            2
        }
    }
}

async fn run_inner(cli: Cli) -> Result<i32, ClinquiryError> {
    #[cfg(feature = "ai")]
    if let Commands::Ai { command } = &cli.command {
        return crate::ai::run_ai(command, &cli.database).await;
    }
    let service = Clinquiry::open(&cli.database).await?;
    match cli.command {
        Commands::CreateToken { actor, role } => {
            println!("{}", service.store.create_token(&actor, &role).await?);
        }
        Commands::RevokeToken { token_id } => {
            service.store.revoke_token(token_id).await?;
            println!("revoked token {token_id}");
        }
        Commands::ListTokens => {
            println!(
                "{}",
                serde_json::to_string_pretty(&service.store.list_tokens().await?)?
            );
        }
        Commands::CreateUser {
            username,
            display_name,
            role,
            password_stdin,
            generate_password,
        } => {
            let password = read_password(password_stdin, generate_password)?;
            let user = service
                .create_user(&username, &display_name, &role, password.as_deref(), "cli")
                .await?;
            println!("{}", serde_json::to_string_pretty(&user)?);
            if generate_password {
                println!(
                    "generated password (shown once): {}",
                    password.unwrap_or_default()
                );
            }
        }
        Commands::SetPassword {
            username,
            password_stdin,
            generate_password,
        } => {
            let password = read_password(password_stdin, generate_password)?.ok_or_else(|| {
                ClinquiryError::bad("choose --password-stdin or --generate-password")
            })?;
            service.set_password(&username, &password, "cli").await?;
            if generate_password {
                println!("generated password (shown once): {password}");
            }
        }
        Commands::Grant {
            username,
            patient_id,
            revoke,
        } => {
            let user = service
                .user_by_username(&username)
                .await?
                .ok_or_else(|| ClinquiryError::bad(format!("unknown user {username}")))?;
            let admin = service.first_admin().await?;
            service
                .set_viewable(
                    user["user_id"].as_i64().unwrap_or(0),
                    patient_id,
                    !revoke,
                    &admin,
                )
                .await?;
        }
        Commands::SeedDemo { admin } => {
            println!(
                "{}",
                seed_demo(&service, &admin, "demo-provider", 12).await?
            );
        }
        Commands::Serve {
            host,
            port,
            tls_cert,
            tls_key,
            behind_tls_proxy,
        } => {
            if tls_cert.is_some() != tls_key.is_some() {
                return Err(ClinquiryError::bad(
                    "--tls-cert and --tls-key must be given together",
                ));
            }
            refuse_public_bind(&host, tls_cert.is_some(), behind_tls_proxy)?;
            if tls_cert.is_some() {
                return Err(ClinquiryError::bad(
                    "TLS termination for the Rust API is provided by a reverse proxy; bind loopback or use --behind-tls-proxy",
                ));
            }
            let state = Arc::new(ApiState {
                service,
                tls_enabled: false,
            });
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|_| ClinquiryError::bad("invalid bind address"))?;
            println!("Clinquiry API listening on http://{host}:{port}");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
            axum::serve(listener, router(state))
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
        }
        Commands::ServePortal {
            host,
            port,
            tls_cert,
            tls_key,
            insecure_cookies,
        } => {
            if tls_cert.is_some() != tls_key.is_some() {
                return Err(ClinquiryError::bad(
                    "--tls-cert and --tls-key must be given together",
                ));
            }
            if !crate::api::loopback(&host) && tls_cert.is_none() {
                return Err(ClinquiryError::bad(
                    "non-loopback portal binding requires --tls-cert/--tls-key (or run behind a TLS proxy)",
                ));
            }
            if tls_cert.is_some() {
                return Err(ClinquiryError::bad(
                    "TLS termination for the Rust portal is provided by a reverse proxy; bind loopback for evaluation",
                ));
            }
            let secret = portal_secret()?;
            let state = Arc::new(PortalState::new(service, secret, !insecure_cookies)?);
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|_| ClinquiryError::bad("invalid bind address"))?;
            println!("Clinquiry portal listening on http://{host}:{port}");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
            axum::serve(listener, portal_router(state))
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
        }
        #[cfg(feature = "ai")]
        Commands::Ai { .. } => unreachable!(),
    }
    Ok(0)
}
