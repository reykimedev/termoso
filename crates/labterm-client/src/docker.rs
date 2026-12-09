//! A host's Docker dashboard, read through its SSH connection: the Engine API over an SSH
//! stream to the engine's socket, or the `docker` CLI. Read-only.

use labterm_core::model::{DOCKER_SOURCE_API, DOCKER_SOURCE_CLI, HostDocker};
use labterm_dash::docker;

use crate::error::{ClientError, Result};

/// Check a Docker section before it is saved.
pub fn validate(d: &HostDocker) -> Result<()> {
    if !d.source.is_empty() && d.source != DOCKER_SOURCE_API && d.source != DOCKER_SOURCE_CLI {
        return Err(ClientError::invalid(format!(
            "unknown Docker source: {}",
            d.source
        )));
    }
    if let Some(s) = d.socket.as_deref().filter(|s| !s.is_empty())
        && !docker::valid_socket(s)
    {
        return Err(ClientError::invalid(format!("not a socket path: {s}")));
    }
    if let Some(p) = d.project.as_deref().filter(|p| !p.is_empty())
        && !docker::valid_project(p)
    {
        return Err(ClientError::invalid(format!(
            "not a Compose project name: {p} (lowercase letters, digits, - and _)"
        )));
    }
    Ok(())
}

/// The section as saved: empty strings become unset, the default source is left empty.
pub fn clean(d: &HostDocker) -> Result<HostDocker> {
    let tidy = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let out = HostDocker {
        source: if d.source == DOCKER_SOURCE_API {
            String::new()
        } else {
            d.source.trim().to_owned()
        },
        socket: tidy(&d.socket).filter(|s| s != docker::DEFAULT_SOCKET),
        sudo: d.sudo,
        project: tidy(&d.project),
    };
    validate(&out)?;
    Ok(out)
}

#[cfg(feature = "dashboards")]
pub use read::read;

#[cfg(feature = "dashboards")]
mod read {
    use std::time::Duration;

    use labterm_core::model::{DOCKER_SOURCE_CLI, HostDocker};
    use labterm_core::ssh::SshClient;
    use labterm_dash::docker::{self, Inputs};
    use labterm_dash::{Dashboard, http};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use crate::error::{ClientError, Result};

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn dash(e: labterm_dash::Error) -> ClientError {
        ClientError::invalid(e.to_string())
    }

    /// Stats requests sent before their answers are read, so the engine works on them at once.
    const STATS_BATCH: usize = 20;

    async fn send(
        client: &SshClient,
        socket: &str,
        path: &str,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + use<>> {
        let mut s = client.direct_streamlocal(socket).await.map_err(|e| {
            ClientError::invalid(format!(
                "could not open the Docker socket {socket} over SSH ({e}); is the user in the docker group, and does sshd allow stream forwarding?"
            ))
        })?;
        s.write_all(&http::get("docker", path, None)).await?;
        s.flush().await?;
        Ok(s)
    }

    async fn answer(mut s: impl AsyncRead + Unpin) -> Result<http::Response> {
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            if let Some((resp, _)) = http::parse(&buf, false).map_err(dash)? {
                return Ok(resp);
            }
            let n = tokio::time::timeout(Duration::from_secs(30), s.read(&mut chunk))
                .await
                .map_err(|_| ClientError::invalid("the Docker engine stopped answering"))??;
            if n == 0 {
                return http::parse(&buf, true)
                    .map_err(dash)?
                    .map(|(r, _)| r)
                    .ok_or_else(|| ClientError::invalid("the Docker engine closed the stream"));
            }
            if buf.len() + n > http::MAX_RESPONSE {
                return Err(ClientError::invalid("the Docker answer is too large"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn read_api(client: &SshClient, d: &HostDocker, source: &str) -> Result<Dashboard> {
        let socket = d.socket.as_deref().unwrap_or(docker::DEFAULT_SOCKET);
        let project = d.project.as_deref();
        let mut inputs = Inputs::for_project(project);
        for r in docker::api_requests(project).map_err(dash)? {
            let resp = answer(send(client, socket, &r.path).await?).await?;
            inputs.add(r.part, resp.status, &resp.body).map_err(dash)?;
        }
        for batch in inputs.running_ids().chunks(STATS_BATCH) {
            let mut open = Vec::new();
            for id in batch {
                let path = docker::stats_path(id).map_err(dash)?;
                if let Ok(s) = send(client, socket, &path).await {
                    open.push((id.clone(), s));
                }
            }
            for (id, s) in open {
                if let Ok(r) = answer(s).await {
                    inputs.add_stats(&id, r.status, &r.body);
                }
            }
        }
        Ok(docker::render(&inputs, source, now()))
    }

    async fn read_cli(client: &SshClient, d: &HostDocker, source: &str) -> Result<Dashboard> {
        let cmd = docker::cli_script(d.sudo, d.project.as_deref()).map_err(dash)?;
        let out = client
            .exec_limited(&cmd, docker::MAX_OUTPUT, Duration::from_secs(60))
            .await?;
        if out.timed_out {
            return Err(ClientError::invalid(
                "docker did not answer within 60 seconds",
            ));
        }
        if out.truncated {
            return Err(ClientError::invalid("the docker output is too large"));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let inputs = docker::cli_parse(&text, d.project.as_deref()).map_err(dash)?;
        Ok(docker::render(&inputs, source, now()))
    }

    /// Read the engine on `client`'s host the way its Docker section says. `source` is shown
    /// under the title; the API or CLI is added to it.
    pub async fn read(client: &SshClient, d: &HostDocker, host: &str) -> Result<Dashboard> {
        if d.source == DOCKER_SOURCE_CLI {
            read_cli(client, d, &format!("docker CLI on {host}")).await
        } else {
            read_api(client, d, &format!("Docker API on {host}")).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_are_cleaned_and_checked() {
        let d = clean(&HostDocker {
            source: "api".into(),
            socket: Some("/var/run/docker.sock".into()),
            sudo: false,
            project: Some("  ".into()),
        })
        .unwrap();
        assert_eq!(d, HostDocker::default());
        assert!(
            clean(&HostDocker {
                source: "ssh".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            clean(&HostDocker {
                socket: Some("/tmp/$(id)".into()),
                ..Default::default()
            })
            .is_err()
        );
        let d = clean(&HostDocker {
            source: "cli".into(),
            sudo: true,
            project: Some("shop".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(d.source, "cli");
        assert_eq!(d.project.as_deref(), Some("shop"));
    }
}
