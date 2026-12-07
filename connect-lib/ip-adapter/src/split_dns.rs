use std::net::Ipv6Addr;

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub link: u32,
    pub suffix: &'a str,
    pub resolver: Ipv6Addr,
    pub verified_host_routes: &'a [Ipv6Addr],
    pub ready: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    System,
    Refuse,
    Link(u32, Ipv6Addr),
}

pub fn select(query: &str, attachments: &[Attachment<'_>]) -> Decision {
    let query = query.strip_suffix('.').unwrap_or(query);
    let mut result = Decision::System;
    for attachment in attachments {
        let suffix = attachment
            .suffix
            .strip_suffix('.')
            .unwrap_or(attachment.suffix);
        if suffix.is_empty() || suffix.split('.').any(str::is_empty) {
            return Decision::Refuse;
        }
        let start = query.len().saturating_sub(suffix.len());
        if !query
            .get(start..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            || (start != 0 && query.as_bytes()[start - 1] != b'.')
        {
            continue;
        }
        if result != Decision::System
            || !attachment.ready
            || attachment.link == 0
            || !attachment
                .verified_host_routes
                .contains(&attachment.resolver)
        {
            return Decision::Refuse;
        }
        result = Decision::Link(attachment.link, attachment.resolver);
    }
    result
}
