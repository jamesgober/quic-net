//! The static table (RFC 9204 appendix A): 99 entries, indexed from 0.

/// The static table's entries: (name, value).
pub(crate) const STATIC: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// `a` against `b`, bytewise, in a `const` context.
const fn cmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    use core::cmp::Ordering::{Equal, Greater, Less};
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] < b[i] {
            return Less;
        }
        if a[i] > b[i] {
            return Greater;
        }
        i += 1;
    }
    if a.len() < b.len() {
        Less
    } else if a.len() > b.len() {
        Greater
    } else {
        Equal
    }
}

/// Entry `i` against entry `j`: by name, then value, then index, so the
/// first index with a name sorts first among its entries.
const fn before(i: usize, j: usize) -> bool {
    match cmp(STATIC[i].0, STATIC[j].0) {
        core::cmp::Ordering::Less => true,
        core::cmp::Ordering::Greater => false,
        core::cmp::Ordering::Equal => match cmp(STATIC[i].1, STATIC[j].1) {
            core::cmp::Ordering::Less => true,
            core::cmp::Ordering::Greater => false,
            core::cmp::Ordering::Equal => i < j,
        },
    }
}

/// The table's indexes sorted by (name, value), built at compile time.
const SORTED: [u8; 99] = {
    let mut order = [0u8; 99];
    let mut i = 0;
    while i < 99 {
        order[i] = i as u8;
        i += 1;
    }
    // Insertion sort: 99 entries, once, by the compiler.
    let mut i = 1;
    while i < 99 {
        let mut j = i;
        while j > 0 && before(order[j] as usize, order[j - 1] as usize) {
            order.swap(j, j - 1);
            j -= 1;
        }
        i += 1;
    }
    order
};

/// The first position in [`SORTED`] whose entry is not before `(name,
/// value)`; with `value` `None`, the first with this name.
fn lower_bound(name: &[u8], value: Option<&[u8]>) -> usize {
    SORTED.partition_point(|&i| {
        let (n, v) = STATIC[usize::from(i)];
        match n.cmp(name) {
            core::cmp::Ordering::Less => true,
            core::cmp::Ordering::Greater => false,
            core::cmp::Ordering::Equal => value.is_some_and(|value| v < value),
        }
    })
}

/// The index of an entry with exactly this name and value.
pub(crate) fn find(name: &[u8], value: &[u8]) -> Option<usize> {
    let i = usize::from(*SORTED.get(lower_bound(name, Some(value)))?);
    (STATIC[i].0 == name && STATIC[i].1 == value).then_some(i)
}

/// The lowest index of an entry with this name.
pub(crate) fn find_name(name: &[u8]) -> Option<usize> {
    let first = lower_bound(name, None);
    let mut best: Option<usize> = None;
    for &i in SORTED.get(first..)? {
        let i = usize::from(i);
        if STATIC[i].0 != name {
            break;
        }
        best = Some(best.map_or(i, |b| b.min(i)));
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookups_match_a_scan() {
        for (i, (n, v)) in STATIC.iter().enumerate() {
            assert_eq!(find(n, v), STATIC.iter().position(|e| e == &(*n, *v)));
            assert_eq!(find(n, v).map(|f| STATIC[f]), Some(STATIC[i]));
            assert_eq!(find_name(n), STATIC.iter().position(|e| e.0 == *n));
        }
        assert_eq!(find(b":path", b"/"), Some(1));
        assert_eq!(find(b":path", b"/x"), None);
        assert_eq!(find_name(b":method"), Some(15));
        assert_eq!(find_name(b"x-unknown"), None);
        assert_eq!(find_name(b""), None);
        assert_eq!(find(b"zzzz", b""), None);
    }
}
