//! Serves the web interface. It is read once at start, so a request can never
//! reach any other file.

use axum::{
    Router,
    http::{HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::{collections::HashMap, fs, io, path::Path, sync::Arc};

/// Only our own files, no inline scripts, and no framing by other sites.
const POLICY: &str = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

type Files = HashMap<String, (&'static str, Vec<u8>)>;

fn read(dir: &Path, prefix: &str, out: &mut Files) -> io::Result<()> {
    for e in fs::read_dir(dir)? {
        let path = e?.path();
        let name = format!("{prefix}/{}", path.file_name().unwrap_or_default().to_string_lossy());
        if path.is_dir() {
            read(&path, &name, out)?;
            continue;
        }
        let mime = match path.extension().and_then(|x| x.to_str()) {
            Some("html") => "text/html; charset=utf-8",
            Some("js") => "text/javascript",
            Some("css") => "text/css",
            Some("svg") => "image/svg+xml",
            _ => "application/octet-stream",
        };
        out.insert(name, (mime, fs::read(&path)?));
    }
    Ok(())
}

/// `index` is what `/` shows.
pub fn router(dir: &Path, index: &'static str) -> io::Result<Router> {
    let mut files = Files::new();
    read(dir, "", &mut files)?;
    let files = Arc::new(files);
    Ok(Router::new().fallback(get(move |uri: Uri| async move { reply(&files, uri.path(), index) })))
}

fn reply(files: &Files, path: &str, index: &str) -> Response {
    let path = if path == "/" { index } else { path };
    let Some((mime, body)) = files.get(path) else { return StatusCode::NOT_FOUND.into_response() };
    // Names under assets contain a hash of the content.
    let cache = if path.starts_with("/assets/") { "max-age=31536000, immutable" } else { "no-cache" };
    let mut r = body.clone().into_response();
    for (k, v) in [
        (header::CONTENT_TYPE, *mime),
        (header::CACHE_CONTROL, cache),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        r.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_files() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("assets")).unwrap();
        fs::write(d.path().join("index.html"), "x").unwrap();
        fs::write(d.path().join("assets/a.js"), "x").unwrap();
        let mut f = Files::new();
        read(d.path(), "", &mut f).unwrap();
        assert_eq!(reply(&f, "/", "/index.html").headers()["content-type"], "text/html; charset=utf-8");
        assert_eq!(reply(&f, "/assets/a.js", "/index.html").status(), 200);
        for p in ["/assets", "/../etc/passwd", "/assets/../index.html", "/%2e%2e/etc/passwd"] {
            assert_eq!(reply(&f, p, "/index.html").status(), 404, "{p}");
        }
    }
}
