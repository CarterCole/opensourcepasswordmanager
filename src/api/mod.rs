pub mod aws;
pub mod azure;
pub mod bitwarden;
pub mod cloudflare;
pub mod common;
pub mod gcp;
pub mod native;
pub mod security;
pub mod vault;

use axum::http::StatusCode;

/// What a client is told about a failure. A server-side failure (5xx) is logged in
/// full and reported only as "internal error": its text can carry database errors,
/// table and column names, or other detail that is no business of the caller.
pub(crate) fn client_message(status: StatusCode, message: &str) -> &str {
    if status.is_server_error() {
        tracing::error!("{} answered with: {message}", status.as_u16());
        "internal error"
    } else {
        message
    }
}

/// A native-API style `{"error": ...}` response for a server-side failure; the
/// detail goes to the log (see [`client_message`]).
pub(crate) fn internal_error(e: impl std::fmt::Display) -> axum::response::Response {
    use axum::response::IntoResponse;
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let detail = e.to_string();
    (
        status,
        axum::Json(serde_json::json!({ "error": client_message(status, &detail) })),
    )
        .into_response()
}
