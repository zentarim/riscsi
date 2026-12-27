//! Async control endpoint accept/serve on the Main runtime (ADR-0003 / ADR-0044).
//!
//! Wire types and the line codec stay in `riscsi-control` (sync). This module owns
//! Tokio I/O and Control turns under `tokio::sync::Mutex<ControlState>`.
//!
//! Every command is logged at debug on receipt, with each `chap_secret`
//! masked, and every failed Control transaction at warn, or at error for
//! `failed` (ADR-0003).

use std::collections::HashMap;
use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::control_dispatch;
use crate::runtime::ControlState;

/// Next number [`ControlConnection::accept`] hands out.
static NEXT_CONTROL_CONNECTION: AtomicU64 = AtomicU64::new(1);

/// Param whose value never reaches the log (ADR-0130).
const SECRET_PARAM: &str = "chap_secret";

/// What the log writes in place of a [`SECRET_PARAM`] value.
const SECRET_MASK: &str = "***";

/// One accepted control connection, numbered in accept order so that the
/// log tells apart clients that reuse command ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlConnection(u64);

impl ControlConnection {
    /// Number a connection accepted on `endpoint` and log it at debug.
    pub fn accept(endpoint: &str) -> Self {
        let connection = Self(NEXT_CONTROL_CONNECTION.fetch_add(1, Ordering::Relaxed));
        log::debug!("{connection} on {endpoint}");
        connection
    }
}

impl fmt::Display for ControlConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "control connection {}", self.0)
    }
}

/// Bind one Unix control endpoint (removes a stale socket file first).
pub fn bind_control_endpoint(endpoint: &str) -> Result<UnixListener> {
    if let Err(error) = std::fs::remove_file(endpoint)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(UnixListener::bind(endpoint)?)
}

/// Poll every control Unix listener until one accept completes.
pub async fn accept_any_control(
    sockets: &mut HashMap<String, UnixListener>,
) -> (String, std::io::Result<UnixStream>) {
    poll_fn(|cx| {
        for (endpoint, listener) in sockets.iter_mut() {
            match listener.poll_accept(cx) {
                Poll::Ready(result) => {
                    return Poll::Ready((endpoint.clone(), result.map(|(stream, _)| stream)));
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// Listens on one control endpoint, accepting freely (no connection exclusivity).
///
/// Used by unit tests; the Main multiplex owns accepts in production (ADR-0044).
#[cfg(test)]
pub async fn listen(endpoint: String, runtime: Arc<Mutex<ControlState>>) -> Result<()> {
    if endpoint == "-" {
        log::info!("control listener on stdin/stdout");
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();
        let mut read = BufReader::new(stdin);
        let mut write = stdout;
        let connection = ControlConnection::accept(&endpoint);
        serve_connection(&mut read, &mut write, connection, runtime).await?;
        return Ok(());
    }

    log::info!("control listener on {endpoint}");
    let listener = bind_control_endpoint(&endpoint)?;
    loop {
        let (stream, _) = listener.accept().await?;
        let connection = ControlConnection::accept(&endpoint);
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            if let Err(error) = serve_unix_connection(stream, connection, runtime).await {
                log::warn!("{connection} ended: {error}");
            }
        });
    }
}

/// Serve one accepted Unix control connection to completion.
pub async fn serve_unix_connection(
    stream: UnixStream,
    connection: ControlConnection,
    runtime: Arc<Mutex<ControlState>>,
) -> Result<(), riscsi_control::Error> {
    let (read, write) = stream.into_split();
    let mut read = BufReader::new(read);
    let mut write = write;
    serve_connection(&mut read, &mut write, connection, runtime).await
}

/// Runs hello, then commands until the peer closes the stream.
pub async fn serve_connection<R, W>(
    read: &mut R,
    write: &mut W,
    connection: ControlConnection,
    runtime: Arc<Mutex<ControlState>>,
) -> Result<(), riscsi_control::Error>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    accept_hello(read, write).await?;
    while handle_command(read, write, connection, &runtime)
        .await?
        .is_some()
    {}
    Ok(())
}

async fn accept_hello<R, W>(read: &mut R, write: &mut W) -> Result<(), riscsi_control::Error>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let Some(payload) = read_control_line(read).await? else {
        return Err(riscsi_control::Error::StreamClosed);
    };
    let client_hello: riscsi_control::Hello = riscsi_control::decode_line(&payload)?;
    if client_hello.schema.as_str() != riscsi_control::CURRENT_SCHEMA_ID {
        return Err(riscsi_control::Error::UnsupportedSchemaId(
            client_hello.schema.as_str().to_owned(),
        ));
    }
    let accepted = riscsi_control::Hello {
        schema: riscsi_control::SchemaId::current(),
    };
    write_control_json(write, &accepted).await?;
    Ok(())
}

/// Reads, logs and applies one command, logging its failure if it fails.
///
/// The command is logged before it waits for the Control turn, so a command
/// held behind another one shows in the log.
async fn handle_command<R, W>(
    read: &mut R,
    write: &mut W,
    connection: ControlConnection,
    runtime: &Arc<Mutex<ControlState>>,
) -> Result<Option<riscsi_control::Response>, riscsi_control::Error>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let Some(payload) = read_control_line(read).await? else {
        return Ok(None);
    };
    let command: riscsi_control::Command = riscsi_control::decode_line(&payload)?;
    log::debug!(
        "{connection}: command {} {} {} {}",
        command.id.escape_debug(),
        command.layer.escape_debug(),
        command.op.escape_debug(),
        masked_params(&command.params),
    );
    let layer = command.layer.clone();
    let op = command.op.clone();

    let mut runtime = runtime.lock().await;
    let response = control_dispatch::dispatch(&mut runtime, command).await;
    drop(runtime);

    if let Some(error) = &response.error {
        log::log!(
            failure_level(&error.code),
            "{connection}: command {} {} {} failed: {}: {}",
            response.id.escape_debug(),
            layer.escape_debug(),
            op.escape_debug(),
            error.code,
            error.message,
        );
    }

    write_control_json(write, &response).await?;
    Ok(Some(response))
}

/// `params` with the value of every [`SECRET_PARAM`] key, at any depth,
/// replaced by [`SECRET_MASK`].
fn masked_params(params: &serde_json::Value) -> serde_json::Value {
    match params {
        serde_json::Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| {
                let value = if key == SECRET_PARAM {
                    serde_json::Value::from(SECRET_MASK)
                } else {
                    masked_params(value)
                };
                (key.clone(), value)
            })
            .collect(),
        serde_json::Value::Array(items) => items.iter().map(masked_params).collect(),
        other => other.clone(),
    }
}

/// Level of a failed Control transaction: error for `failed`, which a
/// command riscsi-server tried and could not complete answers, warn for
/// every other code, which a refused request or state answers.
fn failure_level(code: &str) -> log::Level {
    match code {
        "failed" => log::Level::Error,
        _ => log::Level::Warn,
    }
}

/// Reads the next control line without its trailing `\n`.
///
/// Either peer closes the stream by writing a lone newline (`b'\n'`), an empty
/// line with no JSON payload. With `-` as the control endpoint that maps to
/// stdin/stdout. An empty line or end of stream returns `Ok(None)`.
async fn read_control_line<R>(read: &mut R) -> Result<Option<Vec<u8>>, riscsi_control::Error>
where
    R: AsyncBufReadExt + Unpin,
{
    let mut buf = Vec::new();
    let len = read.read_until(b'\n', &mut buf).await?;
    if len == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.is_empty() {
        return Ok(None);
    }
    Ok(Some(buf))
}

async fn write_control_json<W, T>(write: &mut W, value: &T) -> Result<(), riscsi_control::Error>
where
    W: AsyncWriteExt + Unpin,
    T: serde::Serialize,
{
    let line = riscsi_control::encode_line(value)?;
    write.write_all(&line).await?;
    write.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests;
