// Copyright 2026 Wolfgang Preier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! HTTP fetch for ACME directory + ARI renewalInfo (GET, no JWS).

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;

use super::ari::{
    directory_renewal_info_url, parse_renewal_info_json, parse_retry_after,
    renewal_info_request_url, AriInfo,
};

/// Timeout for ACME directory / ARI GET requests.
const ARI_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on directory / ARI response body bytes.
const ARI_HTTP_MAX_BODY: usize = 1024 * 1024;

/// Fetch ACME directory and return the `renewalInfo` base URL if present.
pub async fn fetch_renewal_info_base(directory_url: &str) -> Result<Option<String>, String> {
    fetch_renewal_info_base_with_ca(directory_url, None).await
}

/// Fetch the directory using an explicitly configured exclusive trust bundle, if supplied.
pub async fn fetch_renewal_info_base_with_ca(
    directory_url: &str,
    ca_bundle: Option<&str>,
) -> Result<Option<String>, String> {
    let (status, _, body) = http_get(directory_url, ca_bundle).await?;
    if status != StatusCode::OK {
        return Err(format!("ACME directory HTTP {status}"));
    }
    Ok(directory_renewal_info_url(&body))
}

/// GET `{renewalInfo}/{cert_id}` and parse the suggested window + Retry-After hint.
pub async fn fetch_ari_for_cert(
    renewal_info_base: &str,
    cert_id: &str,
) -> Result<(AriInfo, Duration), String> {
    fetch_ari_for_cert_with_ca(renewal_info_base, cert_id, None).await
}

/// Fetch renewal information using the same verified HTTPS transport and trust bundle.
pub async fn fetch_ari_for_cert_with_ca(
    renewal_info_base: &str,
    cert_id: &str,
    ca_bundle: Option<&str>,
) -> Result<(AriInfo, Duration), String> {
    let url = renewal_info_request_url(renewal_info_base, cert_id);
    let (status, retry_hdr, body) = http_get(url.as_str(), ca_bundle).await?;
    if status != StatusCode::OK {
        return Err(format!("ARI HTTP {status}: {body}"));
    }
    let info = parse_renewal_info_json(&body)?;
    let retry = parse_retry_after(retry_hdr.as_deref());
    Ok((info, retry))
}

async fn http_get(
    url: &str,
    ca_bundle: Option<&str>,
) -> Result<(StatusCode, Option<String>, String), String> {
    super::http_client::require_https(url)?;
    let https = super::http_client::acme_https_connector(ca_bundle)?;
    let client = HyperClient::builder(TokioExecutor::new())
        .build::<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>(https);
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(http::header::USER_AGENT, "sedat-acme-ari/0.1")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    tokio::time::timeout(ARI_HTTP_TIMEOUT, async {
        let rsp = client
            .request(req)
            .await
            .map_err(|e| format!("ARI GET: {e}"))?;
        let status = rsp.status();
        let retry = rsp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body_bytes = Limited::new(rsp.into_body(), ARI_HTTP_MAX_BODY)
            .collect()
            .await
            .map_err(|e| format!("ARI body: {e}"))?
            .to_bytes();
        let body = String::from_utf8_lossy(&body_bytes).into_owned();
        Ok((status, retry, body))
    })
    .await
    .map_err(|_| format!("ARI GET timed out after {}s", ARI_HTTP_TIMEOUT.as_secs()))?
}
