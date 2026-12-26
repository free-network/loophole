//! Embedded static assets. Rebuilt into the binary with `include_str!`.

pub const INDEX_HTML: &str = include_str!("../web/index.html");
pub const STYLE_CSS: &str = include_str!("../web/style.css");
pub const APP_JS: &str = include_str!("../web/app.js");
