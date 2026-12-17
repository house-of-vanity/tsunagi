//! Compatibility with deployed v8 mesh peers and v30 local control clients.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use tsunagi::dataplane::PluginCapability;
use tsunagi::{
    ai::{EndpointBadge, PublishedEndpoint},
    ipc::{CONTROL_PROTOCOL, Request, Response},
    proto::message::{Announcement, ControlMessage, Envelope, decode, encode},
};

#[test]
fn legacy_announcements_and_extended_announcements_cross_both_ways() {
    type Legacy = (
        [u8; 32],
        u8,
        bool,
        bool,
        String,
        Vec<PluginCapability>,
        Option<String>,
        Option<bool>,
    );
    let old: Legacy = (
        [3; 32],
        1,
        true,
        false,
        "legacy".into(),
        vec![],
        Some("1.0.12".into()),
        Some(false),
    );
    let bytes = encode(&old).unwrap();
    let ControlMessage::Announce(a) = decode::<Envelope>(&bytes).unwrap().message else {
        panic!("wrong variant")
    };
    assert!(a.ai_endpoints.is_empty());
    let endpoint = PublishedEndpoint {
        id: [9; 16],
        name: "Demo".into(),
        badge: EndpointBadge::Remote,
    };
    let frame = encode(&Envelope {
        network_id: old.0,
        message: ControlMessage::Announce(Announcement {
            ai_endpoints: vec![endpoint.clone()],
            ..a
        }),
    })
    .unwrap();
    assert_eq!(decode::<Legacy>(&frame).unwrap(), old);
    let ControlMessage::Announce(current) = decode::<Envelope>(&frame).unwrap().message else {
        panic!("wrong variant")
    };
    assert_eq!(current.ai_endpoints, [endpoint]);
}

#[test]
fn legacy_local_agent_and_tray_operations_keep_their_discriminants() {
    assert_eq!(CONTROL_PROTOCOL.to_be_bytes(), *b"TSN\x1e");
    assert_eq!(postcard::to_stdvec(&Request::Status).unwrap(), [4]);
    assert_eq!(
        postcard::to_stdvec(&Request::SetHostname("a".into())).unwrap(),
        [6, 1, b'a']
    );
    assert_eq!(
        postcard::to_stdvec(&Response::Hostname("a".into())).unwrap(),
        [7, 1, b'a']
    );
    assert_eq!(
        postcard::to_stdvec(&Response::Error("x".into())).unwrap(),
        [15, 1, b'x']
    );
}

#[test]
fn profile_status_is_opt_in_and_leaves_existing_status_frames_unchanged() {
    use tsunagi::ipc::{NetworkReport, PeerReport, StatusReport};
    let mut report = StatusReport {
        networks: vec![NetworkReport {
            peers: vec![PeerReport::default(), PeerReport::default()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let legacy = postcard::to_stdvec(&Response::Status(Box::new(report.clone()))).unwrap();
    report.networks[0].peers[1].profile = Some([42; 32]);
    assert_eq!(
        legacy,
        postcard::to_stdvec(&Response::Status(Box::new(report.clone()))).unwrap()
    );
    let extended = Response::StatusWithProfiles(Box::new(report));
    let encoded = postcard::to_stdvec(&extended).unwrap();
    assert_eq!(
        postcard::from_bytes::<Response>(&encoded).unwrap(),
        extended
    );
    assert!(postcard::from_bytes::<Response>(&encoded[..encoded.len() - 1]).is_err());
}
