//! HTTP access for `fetch-sources`.

use std::io::{self, Read};
use std::time::Duration;

use fission_data::sources::Transport;

const USER_AGENT: &str = "fission-data-fetch/1";
/// The longest the server may stay silent.
const IDLE: Duration = Duration::from_secs(120);

/// A client that follows redirects and takes a proxy from the environment.
/// Any status of 400 or above is a failure.
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .user_agent(USER_AGENT)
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
