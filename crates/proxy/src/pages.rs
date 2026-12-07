//! Error pages. Built-in pages never echo request data (host, path) to avoid
//! reflected content injection. Administrators may replace them with static
//! files from `proxy.error_pages_dir`, loaded once at startup.

use std::collections::HashMap;
use std::path::Path;

use bytes::Bytes;

/// Largest custom page accepted.
pub const MAX_PAGE_BYTES: u64 = 64 * 1024;

/// Statuses that may get a custom page, plus `maintenance`.
pub const CUSTOM_STATUSES: [u16; 9] = [400, 403, 404, 413, 429, 500, 502, 503, 504];

#[derive(Debug, Clone)]
pub struct Pages {
    custom: HashMap<u16, Bytes>,
    maintenance: Option<Bytes>,
}

impl Pages {
    pub fn builtin() -> Self {
        Self {
            custom: HashMap::new(),
            maintenance: None,
        }
    }

    /// Load `<status>.html` and `maintenance.html` from `dir`. Unreadable,
    /// oversized or non-UTF-8 files are skipped with a warning.
    pub fn load(dir: Option<&Path>) -> Self {
        let mut p = Self::builtin();
        let Some(dir) = dir else {
            return p;
        };
        let read = |name: &str| -> Option<Bytes> {
            let path = dir.join(name);
            let meta = std::fs::metadata(&path).ok()?;
            if !meta.is_file() || meta.len() > MAX_PAGE_BYTES {
                tracing::warn!(path = %path.display(), "custom error page ignored: not a file or larger than 64 KiB");
                return None;
            }
            match std::fs::read(&path) {
                Ok(b) if std::str::from_utf8(&b).is_ok() => Some(Bytes::from(b)),
                Ok(_) => {
                    tracing::warn!(path = %path.display(), "custom error page ignored: not UTF-8");
                    None
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "custom error page unreadable");
                    None
                }
            }
        };
        for code in CUSTOM_STATUSES {
            if let Some(b) = read(&format!("{code}.html")) {
                p.custom.insert(code, b);
            }
        }
        p.maintenance = read("maintenance.html");
        tracing::info!(
            dir = %dir.display(),
            pages = p.custom.len() + usize::from(p.maintenance.is_some()),
            "custom error pages loaded"
        );
        p
    }

    pub fn page(&self, status: u16) -> Bytes {
        match self.custom.get(&status) {
            Some(b) => b.clone(),
            None => Bytes::from_static(builtin(status).as_bytes()),
        }
    }

    pub fn maintenance(&self) -> Bytes {
        self.maintenance
            .clone()
            .unwrap_or_else(|| Bytes::from_static(MAINTENANCE.as_bytes()))
    }
}

pub fn builtin(status: u16) -> &'static str {
    match status {
        400 => PAGE_400,
        403 => PAGE_403,
        404 => PAGE_404,
        413 => PAGE_413,
        429 => PAGE_429,
        502 => PAGE_502,
        503 => PAGE_503,
        504 => PAGE_504,
        _ => PAGE_GENERIC,
    }
}

macro_rules! page_html {
    ($title:literal, $msg:literal) => {
        concat!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>",
            $title,
            "</title><style>body{font-family:system-ui,sans-serif;background:#0b0d12;color:#e6e8ee;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:32rem;padding:2rem;text-align:center}h1{font-size:1.5rem;margin:0 0 .5rem}p{color:#9aa3b2}</style></head><body><main><h1>",
            $title,
            "</h1><p>",
            $msg,
            "</p></main></body></html>"
        )
    };
}

pub const MAINTENANCE: &str = page_html!(
    "Under maintenance",
    "This application is temporarily down for maintenance. Please try again shortly."
);

const PAGE_400: &str = page_html!("Bad request", "The request could not be understood.");
const PAGE_403: &str = page_html!("Forbidden", "Access to this address is not allowed.");
const PAGE_404: &str = page_html!(
    "Site not found",
    "No application is configured for this address."
);
const PAGE_413: &str = page_html!(
    "Request too large",
    "The request body exceeds the allowed size."
);
const PAGE_429: &str = page_html!(
    "Too many requests",
    "You are sending requests too quickly. Please wait and try again."
);
const PAGE_502: &str = page_html!("Bad gateway", "The application did not respond correctly.");
const PAGE_503: &str = page_html!(
    "Service unavailable",
    "The application is currently unavailable. Please try again shortly."
);
const PAGE_504: &str = page_html!(
    "Gateway timeout",
    "The application took too long to respond."
);
const PAGE_GENERIC: &str = page_html!("Request failed", "The request could not be completed.");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_pages_override_builtin_and_bad_files_are_skipped() {
        let dir = std::env::temp_dir().join(format!("ambi-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("404.html"), "<h1>custom 404</h1>").unwrap();
        std::fs::write(dir.join("maintenance.html"), "<h1>back soon</h1>").unwrap();
        std::fs::write(
            dir.join("502.html"),
            vec![b'a'; MAX_PAGE_BYTES as usize + 1],
        )
        .unwrap();
        std::fs::write(dir.join("503.html"), [0xff, 0xfe]).unwrap();
        let p = Pages::load(Some(&dir));
        assert_eq!(&p.page(404)[..], b"<h1>custom 404</h1>");
        assert_eq!(&p.maintenance()[..], b"<h1>back soon</h1>");
        assert_eq!(&p.page(502)[..], PAGE_502.as_bytes());
        assert_eq!(&p.page(503)[..], PAGE_503.as_bytes());
        assert_eq!(&p.page(418)[..], PAGE_GENERIC.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
