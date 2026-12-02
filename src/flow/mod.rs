//! Authorization-code, callback, token, and logout flows.

pub mod authorize;
pub mod callback;
pub mod logout;
pub mod token;

fn has_invalid_endpoint_query(url: &url::Url, is_reserved: impl Fn(&str) -> bool) -> bool {
    let mut keys = std::collections::HashSet::new();
    url.query_pairs()
        .any(|(key, _)| key.is_empty() || is_reserved(&key) || !keys.insert(key.into_owned()))
}
