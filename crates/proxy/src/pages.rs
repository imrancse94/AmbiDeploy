//! Static error pages. Never echo request data (host, path) to avoid
//! reflected content injection.

pub fn page(status: u16) -> &'static str {
    match status {
        404 => PAGE_404,
        413 => PAGE_413,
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

const PAGE_404: &str = page_html!(
    "Site not found",
    "No application is configured for this address."
);
const PAGE_413: &str = page_html!(
    "Request too large",
    "The request body exceeds the allowed size."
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
