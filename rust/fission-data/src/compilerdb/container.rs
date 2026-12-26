//! A throwaway container of a pinned image, without network access.

use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};

/// A directory of the host shared with a container.
#[derive(Debug, Clone, Copy)]
pub struct Mount<'a> {
    pub host: &'a Path,
    pub inside: &'a str,
    pub writable: bool,
}

/// What a command printed.
#[derive(Debug)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command of the host and returns what it printed; a failure carries
/// the end of its error output.
pub fn run(program: &str, arguments: &[&str]) -> Result<Output> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| Error::value(format!("cannot run {program}: {error}")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        return Err(Error::value(format!(
            "{program} {} failed with {}: {}",
            arguments.join(" "),
            output.status,
            tail.join("\n")
        )));
    }
    Ok(Output { stdout, stderr })
}

/// Removed when dropped.
#[derive(Debug)]
pub struct Container {
    id: String,
}

impl Container {
    /// Starts `image`, which must be named by digest, for `platform`.
    pub fn start(image: &str, platform: &str, mounts: &[Mount<'_>]) -> Result<Self> {
        let mut arguments: Vec<String> = [
            "run",
            "--detach",
            "--rm",
            "--network",
            "none",
            "--platform",
            platform,
        ]
        .map(str::to_owned)
        .to_vec();
        for mount in mounts {
            let host = mount.host.to_str().ok_or_else(|| {
                Error::value(format!("{}: not a UTF-8 path", mount.host.display()))
            })?;
            let mode = if mount.writable { "rw" } else { "ro" };
            arguments.push("--volume".to_owned());
            arguments.push(format!("{host}:{}:{mode}", mount.inside));
        }
        // The sleep bounds the life of a container that is never removed.
        arguments.extend([image, "sleep", "7200"].map(str::to_owned));
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let id = run("docker", &arguments)?.stdout.trim().to_owned();
        Ok(Self { id })
    }

    /// Runs a command without a shell, in `directory`.
    pub fn exec(&self, directory: &str, command: &[&str]) -> Result<Output> {
        let mut arguments = vec!["exec", "--workdir", directory, &self.id];
        arguments.extend_from_slice(command);
        run("docker", &arguments)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // Nothing can be done if removal fails; the sleep ends it anyway.
        let _ = run("docker", &["rm", "--force", &self.id]);
    }
}
