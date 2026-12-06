use gc_core::codes::ServerInvite;
use gc_core::crypto::default_transport_suites;
use gc_core::identity::Identity;
use gc_core::net::{accept, connect};
use gc_core::protocol::*;
use gc_core::server::{create_server, start_server};
use tokio::net::TcpListener;

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
    (l, a)
}

#[tokio::test]
async fn peers_authenticate_and_exchange_messages() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Identity::generate("bob").unwrap();
    let suites = default_transport_suites();
    let (l, addr) = listener().await;
    let bob2 = bob.clone();
    let s2 = suites.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = l.accept().await.unwrap();
        let mut c = accept(stream, &bob2, &s2).await.unwrap();
        let m: PeerMsg = c.receiver.recv().await.unwrap();
        (c.peer, m)
    });
    let mut c = connect(&addr, &alice, &suites, Some(bob.user_id())).await.unwrap();
    assert_eq!(c.peer.user_id, bob.user_id());
    assert_eq!(c.peer.display_name, "bob");
    c.sender.send(&PeerMsg::Direct { id: [1; 16], ts: 1, text: "hello bob".into() }).await.unwrap();
    let (peer, msg) = server.await.unwrap();
    assert_eq!(peer.user_id, alice.user_id());
    assert!(matches!(msg, PeerMsg::Direct { text, .. } if text == "hello bob"));
}

#[tokio::test]
async fn identity_pinning_rejects_impostor() {
    let alice = Identity::generate("alice").unwrap();
    let mallory = Identity::generate("mallory").unwrap();
    let bob = Identity::generate("bob").unwrap();
    let suites = default_transport_suites();
    let (l, addr) = listener().await;
    let s2 = suites.clone();
    tokio::spawn(async move {
        let (stream, _) = l.accept().await.unwrap();
        let _ = accept(stream, &mallory, &s2).await;
    });
    let err = connect(&addr, &alice, &suites, Some(bob.user_id())).await.err().unwrap();
    assert!(err.to_string().contains("identity mismatch"), "{err}");
}

#[tokio::test]
async fn suite_negotiation_honours_restrictions() {
    let a = Identity::generate("a").unwrap();
    let b = Identity::generate("b").unwrap();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (stream, _) = l.accept().await.unwrap();
        let _ = accept(stream, &b, &["noise-xx-25519-aesgcm-sha512".to_string()]).await;
    });
    let c = connect(&addr, &a, &default_transport_suites(), None).await.unwrap();
    assert_eq!(c.peer.suite, "noise-xx-25519-aesgcm-sha512");

    let b = Identity::generate("b").unwrap();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (stream, _) = l.accept().await.unwrap();
        let _ = accept(stream, &b, &["noise-xx-25519-aesgcm-sha512".to_string()]).await;
    });
    let only_chacha = vec!["noise-xx-25519-chachapoly-blake2b".to_string()];
    assert!(connect(&addr, &a, &only_chacha, None).await.is_err());
}

#[tokio::test]
async fn server_relays_end_to_end_encrypted_messages() {
    let dir = tempfile::tempdir().unwrap();
    let token = [42u8; 16];
    let server_id = create_server(dir.path(), "test", &token).unwrap().user_id();
    let suites = default_transport_suites();
    let handle = start_server(dir.path().to_path_buf(), "127.0.0.1:0".parse().unwrap(), suites.clone())
        .await
        .unwrap();
    let invite = ServerInvite {
        name: "test".into(),
        addr: handle.local_addr.to_string(),
        server_id,
        join_token: token,
        content_key: [7; 32],
        cipher: "aes256gcm".into(),
    };

    let alice = Identity::generate("alice").unwrap();
    let bob = Identity::generate("bob").unwrap();
    let mut a = connect(&invite.addr, &alice, &suites, Some(server_id)).await.unwrap();
    a.sender.send(&ClientToServer::Join { token }).await.unwrap();
    let ServerToClient::Welcome { channels, .. } = a.receiver.recv().await.unwrap() else { panic!() };
    assert_eq!(channels[0].name, "general");

    // Wrong token is refused.
    let eve = Identity::generate("eve").unwrap();
    let mut e = connect(&invite.addr, &eve, &suites, Some(server_id)).await.unwrap();
    e.sender.send(&ClientToServer::Join { token: [0; 16] }).await.unwrap();
    assert!(matches!(e.receiver.recv().await.unwrap(), ServerToClient::Denied { .. }));

    let mut b = connect(&invite.addr, &bob, &suites, Some(server_id)).await.unwrap();
    b.sender.send(&ClientToServer::Join { token }).await.unwrap();
    assert!(matches!(b.receiver.recv().await.unwrap(), ServerToClient::Welcome { .. }));

    // Only the owner (first member: alice) may create channels.
    b.sender.send(&ClientToServer::CreateChannel { name: "nope".into() }).await.unwrap();
    a.sender.send(&ClientToServer::CreateChannel { name: "Off Topic".into() }).await.unwrap();

    let (_, sealed) = seal_channel_message(&invite, &alice, 1, "secret plans", &invite.cipher).unwrap();
    a.sender.send(&ClientToServer::Send { channel: 1, sealed }).await.unwrap();

    let mut saw_error = false;
    let mut saw_channel = false;
    loop {
        match b.receiver.recv::<ServerToClient>().await.unwrap() {
            ServerToClient::Error { .. } => saw_error = true,
            ServerToClient::ChannelCreated(c) => {
                assert_eq!(c.name, "off-topic");
                saw_channel = true;
            }
            ServerToClient::Message { msg, .. } => {
                assert_eq!(msg.from, alice.user_id());
                assert_eq!(open_channel_message(&invite, &msg).unwrap().text, "secret plans");
                break;
            }
            _ => {}
        }
    }
    assert!(saw_error && saw_channel);

    // State (and ciphertext-only history) is persisted.
    handle.shutdown().await;
    let (_, state) = gc_core::server::load_server(dir.path()).unwrap();
    assert_eq!(state.owner, Some(alice.user_id()));
    let stored = &state.history[&1][0];
    assert!(!stored.sealed.ciphertext.windows(12).any(|w| w == b"secret plans"));
}
