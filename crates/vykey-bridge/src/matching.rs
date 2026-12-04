//! Which saved logins belong to a page.
//!
//! A login matches when its site and the page are the same registrable
//! domain (eTLD+1 by the Public Suffix List): `accounts.github.com` matches
//! a login for `github.com`, but `github.com.evil.io`, `evil-github.com` or
//! another `*.co.uk` site do not. Hosts without a registrable domain
//! (`localhost`, IP addresses) must match exactly. A login saved for
//! `https://` never matches an `http://` page, and an explicit port must be
//! the same.

use url::{Host, Url};

/// How well a login's site fits the page; better first when sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// Same host.
    Exact,
    /// Same registrable domain, another subdomain.
    SameSite,
}

/// Parses a login's site as typed by the user: a scheme is optional
/// (`github.com/login` means `https://github.com/login`).
fn parse_saved(site: &str) -> Option<Url> {
    let site = site.trim();
    if site.is_empty() {
        return None;
    }
    let url = if site.contains("://") {
        Url::parse(site).ok()?
    } else {
        Url::parse(&format!("https://{site}")).ok()?
    };
    matches!(url.scheme(), "http" | "https").then_some(url)
}

fn registrable(host: &Host<&str>) -> Option<String> {
    match host {
        Host::Domain(d) => psl::domain_str(d).map(str::to_owned),
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

/// Whether the login saved for `site` may be filled on `page`.
pub fn matches(site: &str, page: &str) -> Option<Match> {
    let saved = parse_saved(site)?;
    let page = Url::parse(page).ok()?;
    match (saved.scheme(), page.scheme()) {
        ("https", "https") | ("http", "http") | ("http", "https") => {}
        _ => return None,
    }
    if saved.port().is_some() && saved.port_or_known_default() != page.port_or_known_default() {
        return None;
    }
    let (saved_host, page_host) = (saved.host()?, page.host()?);
    if saved_host == page_host {
        return Some(Match::Exact);
    }
    let domain = registrable(&saved_host)?;
    (registrable(&page_host).as_deref() == Some(domain.as_str())).then_some(Match::SameSite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_site() {
        assert_eq!(
            matches("https://github.com/login", "https://github.com/session"),
            Some(Match::Exact)
        );
        assert_eq!(
            matches("github.com", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            matches("github.com", "https://gist.github.com/"),
            Some(Match::SameSite)
        );
        assert_eq!(
            matches(
                "https://accounts.example.co.uk",
                "https://www.example.co.uk/"
            ),
            Some(Match::SameSite)
        );
        assert_eq!(
            matches("GitHub.com", "https://github.COM/"),
            Some(Match::Exact)
        );
        // An http login may fill its https page, not the other way round.
        assert_eq!(matches("http://a.com", "https://a.com"), Some(Match::Exact));
        assert_eq!(matches("https://a.com", "http://a.com"), None);
    }

    #[test]
    fn look_alikes_do_not_match() {
        assert_eq!(matches("github.com", "https://github.com.evil.io/"), None);
        assert_eq!(matches("github.com", "https://evil-github.com/"), None);
        assert_eq!(
            matches("github.com", "https://githubusercontent.com/"),
            None
        );
        // Different registrable domains under a public suffix.
        assert_eq!(matches("a.co.uk", "https://b.co.uk/"), None);
        assert_eq!(matches("user.github.io", "https://other.github.io/"), None);
    }

    #[test]
    fn hosts_without_registrable_domain() {
        assert_eq!(
            matches("http://localhost:8080", "http://localhost:8080/x"),
            Some(Match::Exact)
        );
        assert_eq!(
            matches("http://localhost:8080", "http://localhost:9090/"),
            None
        );
        assert_eq!(
            matches("192.168.1.1", "https://192.168.1.1/"),
            Some(Match::Exact)
        );
        assert_eq!(matches("192.168.1.1", "https://192.168.1.2/"), None);
        assert_eq!(matches("localhost", "https://evil.localhost/"), None);
    }

    #[test]
    fn junk() {
        assert_eq!(matches("", "https://a.com"), None);
        assert_eq!(matches("a.com", "about:blank"), None);
        assert_eq!(matches("a.com", "file:///etc/passwd"), None);
        assert_eq!(matches("ftp://a.com", "https://a.com"), None);
        assert_eq!(matches("a.com", "chrome-extension://abc/x.html"), None);
    }
}
