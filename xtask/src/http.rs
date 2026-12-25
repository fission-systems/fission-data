//! HTTP access for `fetch-sources` and `collect fetch`.

use std::io::{self, Read};
use std::time::Duration;

use fission_data::sources::Transport;

const USER_AGENT: &str = "fission-data-fetch/1";
/// Names the tool and nothing about who runs it.
const COLLECT_USER_AGENT: &str = "fkb-collect/1";
/// The longest the server may stay silent.
const IDLE: Duration = Duration::from_secs(120);

/// A client that follows redirects and takes a proxy from the environment.
/// Any status of 400 or above is a failure.
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    /// The client of `fetch-sources`.
    pub fn new() -> Self {
        Self::with(USER_AGENT, false)
    }

    /// The client of `collect`: https only, redirects included, under a user
    /// agent that names nobody.
    pub fn collect() -> Self {
        Self::with(COLLECT_USER_AGENT, true)
    }

    fn with(user_agent: &str, https_only: bool) -> Self {
        let config = ureq::Agent::config_builder()
            .user_agent(user_agent)
            .https_only(https_only)
            .timeout_connect(Some(IDLE))
            .timeout_per_write(Some(IDLE))
            .timeout_per_read(Some(IDLE))
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl Transport for Http {
    fn open(&mut self, url: &str) -> io::Result<Box<dyn Read>> {
        let response = self.agent.get(url).call().map_err(ureq::Error::into_io)?;
        Ok(Box::new(response.into_body().into_reader()))
    }

    fn pause(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn collect_sends_its_generic_user_agent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request: Vec<String> = BufReader::new(stream.try_clone().unwrap())
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            request
        });
        // `collect` itself speaks https only, which this server does not.
        let mut client = Http::with(COLLECT_USER_AGENT, false);
        let mut body = String::new();
        client
            .open(&url)
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();

        assert_eq!(body, "ok");
        let request = server.join().unwrap();
        assert!(
            request
                .iter()
                .any(|line| line.eq_ignore_ascii_case("user-agent: fkb-collect/1")),
            "{request:?}"
        );
    }

    #[test]
    fn collect_downloads_over_https_only() {
        let Err(error) = Http::collect().open("http://127.0.0.1:9/file") else {
            panic!("a plain connection was opened");
        };
        assert!(error.to_string().contains("https"), "{error}");
    }
}
