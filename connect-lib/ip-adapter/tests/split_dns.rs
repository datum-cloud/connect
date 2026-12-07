use connect_ip_adapter::split_dns::{Attachment, Decision, select};

#[test]
fn private_lookup_stays_with_one_verified_attachment_or_is_refused() {
    let resolver = "fd53::53".parse().unwrap();
    let mut blue = Attachment {
        link: 3,
        suffix: "datum.internal",
        resolver,
        verified_host_routes: &[],
        ready: false,
    };
    let query = "guest.DATUM.internal.";
    assert_eq!(select(query, &[blue]), Decision::Refuse);
    blue.ready = true;
    assert_eq!(select(query, &[blue]), Decision::Refuse);
    blue.verified_host_routes = std::slice::from_ref(&resolver);
    assert_eq!(select(query, &[blue]), Decision::Link(3, resolver));
    let red = Attachment { link: 7, ..blue };
    assert_eq!(select(query, &[blue, red]), Decision::Refuse);
    assert_eq!(select(query, &[red, blue]), Decision::Refuse);
    assert_eq!(select("notdatum.internal", &[blue, red]), Decision::System);
    assert_eq!(select(query, &[red]), Decision::Link(7, resolver));
    assert_eq!(select(query, &[]), Decision::System);
}
