use licash::spend::ChainProfile;
use licash_wallet::{Response, Transport};
use std::time::Duration;

/// The largest answer [`Transport::request`] reads, as `licash-transport`.
const MAX_ANSWER: usize = 4 << 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// The licash wallet's way to its hub: plain HTTP(S) with reqwest.
#[derive(Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client })
    }

    /// The chain the hub at `url` follows, from its info.
    pub async fn hub_network(&self, url: &str) -> Result<ChainProfile, String> {
        let response = self
            .request(&format!("{url}{}", licash_api::INFO), None)
            .await?;
        if response.status != 200 {
            return Err(format!("hub {url} answered {}", response.status));
        }
        let info: licash_api::Info = serde_json::from_slice(&response.body)
            .map_err(|e| format!("hub {url} sent no info: {e}"))?;
        let locks = info
            .locks
            .ok_or_else(|| format!("hub {url} follows no chain: it takes no locks"))?;
        let checkpoint = locks
            .checkpoint()
            .map_err(|e| format!("hub {url} sent a bad checkpoint: {e:?}"))?;
        Ok(checkpoint.profile())
    }

    async fn fetch(
        &self,
        url: &str,
        body: Option<Vec<u8>>,
        max: usize,
        timeout: Duration,
    ) -> Result<Response, String> {
        let request = match body {
            Some(body) => self
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body),
            None => self.client.get(url),
        };
        let mut response = request
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > max {
                return Err(format!("{url} answered more than {max} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response { status, body })
    }
}

impl Transport for HttpTransport {
    async fn request(&self, url: &str, body: Option<Vec<u8>>) -> Result<Response, String> {
        self.fetch(url, body, MAX_ANSWER, REQUEST_TIMEOUT).await
    }

    async fn download(&self, url: &str, max: usize) -> Result<Response, String> {
        self.fetch(url, None, max, DOWNLOAD_TIMEOUT).await
    }
}
