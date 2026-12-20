//! Shared HTTP client and bounded JSON fetching for provider documents.
//!
//! Provider documents (the discovery document and the JWKS) are fetched from URLs that the
//! caller configures or that the provider publishes. The fetch has to stay safe when the
//! remote end is slow, large or hostile, so it uses one shared client with timeouts and no
//! redirects, and it caps the size of the response body.

use std::{sync::OnceLock, time::Duration};

use reqwest::{Client, redirect};
use serde::de::DeserializeOwned;

/// Largest provider document the crate reads (1 MiB).
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Total time allowed for one provider request, including reading the body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed to establish the connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();

/// Returns the shared client, building it on first use.
///
/// One client keeps one connection pool for all requests. It follows no redirects, so a
/// provider document cannot send the request to another host or downgrade it to cleartext.
fn client() -> Result<&'static Client, String> {
    CLIENT
        .get_or_init(|| {
            Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .redirect(redirect::Policy::none())
                .build()
                .map_err(|e| format!("failed to build HTTP client: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Fetches `url` and parses the body as JSON, reading at most `max_bytes` of it.
///
/// Fails when the status is not a success, when the announced or the actual body size
/// exceeds `max_bytes`, or when the body is not valid JSON for `T`.
pub async fn get_json_limited<T: DeserializeOwned>(
    url: &str,
    max_bytes: usize,
) -> Result<T, String> {
    let mut response = client()?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    let status = response.status();
    if !status.is_success() {
        return Err(format!("unexpected status {status}"));
    }

    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(format!("response is larger than {max_bytes} bytes"));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read response: {e}"))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!("response is larger than {max_bytes} bytes"));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    /// Serves one canned HTTP response on a loopback port and returns the URL.
    fn serve_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&response);
            }
        });
        format!("http://{addr}/")
    }

    fn http_response(status: &str, headers: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn reads_a_small_json_document() {
        let url = serve_once(http_response("200 OK", "", r#"{"a":1}"#));
        let value: serde_json::Value = get_json_limited(&url, 1024).await.expect("parses");
        assert_eq!(value["a"], 1);
    }

    #[tokio::test]
    async fn rejects_a_response_larger_than_the_limit() {
        let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(2048));
        let url = serve_once(http_response("200 OK", "", &body));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("too large").contains("larger than"));
    }

    #[tokio::test]
    async fn rejects_an_oversized_body_without_a_content_length() {
        let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(2048));
        let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").into_bytes();
        let url = serve_once(response);
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("too large").contains("larger than"));
    }

    #[tokio::test]
    async fn rejects_an_error_status() {
        let url = serve_once(http_response("500 Internal Server Error", "", "{}"));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("bad status").contains("500"));
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let url = serve_once(http_response(
            "302 Found",
            "Location: http://127.0.0.1:1/elsewhere\r\n",
            "",
        ));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("redirect").contains("302"));
    }

    #[tokio::test]
    async fn rejects_invalid_json() {
        let url = serve_once(http_response("200 OK", "", "not json"));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("bad json").contains("invalid JSON"));
    }
}
