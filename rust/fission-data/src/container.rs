//! Running the tools of the pinned toolchain: the compiler and the GNU binary
//! utilities come from the digest-pinned image, never from the host.

use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};
use crate::text::decode;

/// A host file or directory that the container sees.
#[derive(Debug, Clone, Copy)]
pub struct Mount<'a> {
    pub host: &'a Path,
    pub container: &'a str,
    pub read_only: bool,
}

/// One command of the toolchain.
#[derive(Debug, Clone, Copy)]
pub struct Invocation<'a> {
    pub mounts: &'a [Mount<'a>],
    /// The working directory in the container.
    pub cwd: &'a str,
    /// Variables added to the environment of the image.
    pub env: &'a [(&'a str, &'a str)],
    pub command: &'a [&'a str],
}

pub trait Toolchain {
    /// The image reference that the build records.
    fn image(&self) -> &str;

    /// The platform of the image.
    fn platform(&self) -> &str;

    /// Runs the command and returns its standard output and standard error
    /// together; a command that fails is an error with that output.
    fn run(&self, invocation: &Invocation<'_>) -> Result<String>;
}

/// Each command runs in a new container of the image, without network.
#[derive(Debug, Clone)]
pub struct Docker {
    pub image: String,
    pub platform: String,
}

/// `uid:gid` of the owner of `path`, so that the files a container writes
/// belong to the caller.
#[cfg(unix)]
fn owner(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path).ok()?;
    Some(format!("{}:{}", metadata.uid(), metadata.gid()))
}

#[cfg(not(unix))]
fn owner(_: &Path) -> Option<String> {
    None
}

fn volume(mount: &Mount<'_>) -> Result<String> {
    let host = mount
        .host
        .to_str()
        .filter(|host| !host.contains(':'))
        .ok_or_else(|| {
            Error::value(format!(
                "cannot mount {}: the path holds a ':' or is not UTF-8",
                mount.host.display()
            ))
        })?;
    let mode = if mount.read_only { ":ro" } else { "" };
    Ok(format!("{host}:{}{mode}", mount.container))
}

impl Docker {
    fn arguments(&self, invocation: &Invocation<'_>, user: Option<&str>) -> Result<Vec<String>> {
        let mut arguments = vec![
            "run",
            "--rm",
            "--platform",
            &self.platform,
            "--network",
            "none",
        ];
        if let Some(user) = user {
            arguments.extend(["--user", user]);
        }
        let env: Vec<String> = invocation
            .env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        for variable in std::iter::once("HOME=/tmp").chain(env.iter().map(String::as_str)) {
            arguments.extend(["--env", variable]);
        }
        let volumes: Vec<String> = invocation
            .mounts
            .iter()
            .map(volume)
            .collect::<Result<_>>()?;
        for volume in &volumes {
            arguments.extend(["--volume", volume]);
        }
        // The shell only joins standard error to standard output, in order.
        arguments.extend([
            "--workdir",
            invocation.cwd,
            &self.image,
            "sh",
            "-c",
            "exec \"$@\" 2>&1",
            "sh",
        ]);
        arguments.extend(invocation.command);
        Ok(arguments.into_iter().map(str::to_owned).collect())
    }
}

/// The output of a finished command, or the error that names it.
fn outcome(
    invocation: &Invocation<'_>,
    success: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<String> {
    if !success {
        return Err(Error::value(format!(
            "command failed in {}: {}\n{}{}",
            invocation.cwd,
            invocation.command.join(" "),
            String::from_utf8_lossy(stdout),
            String::from_utf8_lossy(stderr),
        )));
    }
    Ok(decode(stdout)?.to_owned())
}

impl Toolchain for Docker {
    fn image(&self) -> &str {
        &self.image
    }

    fn platform(&self) -> &str {
        &self.platform
    }

    fn run(&self, invocation: &Invocation<'_>) -> Result<String> {
        // The first mount is the build directory.
        let user = invocation
            .mounts
            .first()
            .and_then(|mount| owner(mount.host));
        let output = Command::new("docker")
            .args(self.arguments(invocation, user.as_deref())?)
            .output()
            .map_err(|error| Error::value(format!("cannot run docker: {error}")))?;
        outcome(
            invocation,
            output.status.success(),
            &output.stdout,
            &output.stderr,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docker() -> Docker {
        Docker {
            image: "gcc@sha256:ab".to_owned(),
            platform: "linux/amd64".to_owned(),
        }
    }

    #[test]
    fn a_command_runs_in_the_pinned_image_with_its_mounts() {
        let mounts = [
            Mount {
                host: Path::new("/h/build"),
                container: "/tmp/b",
                read_only: false,
            },
            Mount {
                host: Path::new("/h/a.tar.gz"),
                container: "/inputs/source.tar.gz",
                read_only: true,
            },
        ];
        let invocation = Invocation {
            mounts: &mounts,
            cwd: "/tmp/b",
            env: &[("CC", "gcc")],
            command: &["make", "CFLAGS=-g -O2"],
        };
        let arguments = docker().arguments(&invocation, Some("501:20")).unwrap();
        let expected = [
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--network",
            "none",
            "--user",
            "501:20",
            "--env",
            "HOME=/tmp",
            "--env",
            "CC=gcc",
            "--volume",
            "/h/build:/tmp/b",
            "--volume",
            "/h/a.tar.gz:/inputs/source.tar.gz:ro",
            "--workdir",
            "/tmp/b",
            "gcc@sha256:ab",
            "sh",
            "-c",
            "exec \"$@\" 2>&1",
            "sh",
            "make",
            "CFLAGS=-g -O2",
        ];
        assert_eq!(arguments, expected);
        let without_user = docker().arguments(&invocation, None).unwrap();
        assert!(!without_user.contains(&"--user".to_owned()));
    }

    #[test]
    fn a_mount_path_that_docker_would_split_is_rejected() {
        let mounts = [Mount {
            host: Path::new("/h/a:b"),
            container: "/tmp/b",
            read_only: false,
        }];
        let invocation = Invocation {
            mounts: &mounts,
            cwd: "/tmp/b",
            env: &[],
            command: &["true"],
        };
        let error = docker().arguments(&invocation, None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "cannot mount /h/a:b: the path holds a ':' or is not UTF-8"
        );
    }

    #[test]
    fn a_failed_command_is_reported_with_its_output() {
        let invocation = Invocation {
            mounts: &[],
            cwd: "/tmp/b",
            env: &[],
            command: &["make", "-j1"],
        };
        let error = outcome(&invocation, false, b"boom\n", b"").unwrap_err();
        assert_eq!(
            error.to_string(),
            "command failed in /tmp/b: make -j1\nboom\n"
        );
        assert_eq!(outcome(&invocation, true, b"ok\n", b"").unwrap(), "ok\n");
        let error = outcome(&invocation, true, b"\xff", b"").unwrap_err();
        assert_eq!(
            error.to_string(),
            "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte"
        );
    }
}
