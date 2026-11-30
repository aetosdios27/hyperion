use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "$HYPERION_UI_DIST"]
struct UiAssets;

/// Builds an Axum router that serves embedded UI static files with proper `Content-Type`
/// headers and SPA fallback to `index.html` for non-`/api/*` routes.
pub fn ui_static_router() -> Router {
    Router::new().fallback(serve_ui)
}

async fn serve_ui(uri: Uri) -> Response {
    let raw_path = uri.path();
    let trimmed = raw_path.trim_start_matches('/');

    // Reject traversal attempts or backslash/null characters.
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains('\0') {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Never SPA-fallback API routes.
    if trimmed == "api" || trimmed.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Root path serves index.html directly.
    if trimmed.is_empty() {
        return serve_embedded_file("index.html");
    }

    // Serve exact embedded static asset when present.
    if let Some(file) = UiAssets::get(trimmed) {
        return build_asset_response(trimmed, file.data.into_owned());
    }

    // Missing static assets (e.g., `/assets/missing.js` or `/favicon.ico`) should 404
    // rather than returning HTML.
    if is_likely_static_asset(trimmed) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // SPA fallback for client-side routes such as `/escalate/:id`.
    serve_embedded_file("index.html")
}

fn serve_embedded_file(path: &str) -> Response {
    match UiAssets::get(path) {
        Some(file) => build_asset_response(path, file.data.into_owned()),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let content_type = if mime == mime_guess::mime::TEXT_HTML {
        "text/html; charset=utf-8".to_owned()
    } else {
        mime.as_ref().to_owned()
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn is_likely_static_asset(trimmed: &str) -> bool {
    if trimmed.starts_with("assets/") {
        return true;
    }
    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    last_segment.contains('.')
}
