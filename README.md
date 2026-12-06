# GroupChat

A security-focused group chat application written in Rust. It runs natively on
Linux, talks **directly** to the people you chat with (no central service),
and also lets anyone run **dedicated community servers** with channels, like
Discord, without those servers ever being able to read messages.

Two people (Alice and Bob, each in their own app) in a community server channel:

![Server channel](docs/server.png)

Direct messages and a peer-to-peer group chat:

![Direct messages](docs/direct.png)
![Group chat](docs/group.png)

## Features

* **Direct messages** — peer-to-peer, end-to-end encrypted, with delivery
  receipts and automatic retry when the other person comes back online.
* **Group chats** — peer-to-peer; every message goes straight to every member
  over its own encrypted session. Nothing is stored on any server.
* **Community servers** — host one from inside the app with a click, or run the
  headless `gc-server` on any always-on machine. Owners create channels;
  members join with an invite code. Servers relay and store **ciphertext only**.
* **Modular encryption** — transport suites and message ciphers are pluggable
  and negotiable (see below).
* **Encrypted at rest** — your identity keys, contacts and history are stored in
  a password-protected vault.
* **Safety numbers** — compare fingerprints out of band and mark contacts as
  verified.

## Building and running (Linux)

Requires a recent Rust toolchain (`rustup`, Rust ≥ 1.80).

```bash
cargo build --release
```

```bash
./target/release/groupchat
```

The GUI uses `eframe`/`egui` with OpenGL and works on both X11 and Wayland.
On a minimal distro you may need the usual desktop libraries
(e.g. on Debian/Ubuntu: `libxkbcommon-x11-0 libgl1 libwayland-client0`).

### Trying it out on one machine

Every profile is independent, so you can run two people side by side:

```bash
./target/release/groupchat --profile alice
```

```bash
./target/release/groupchat --profile bob --port 7778
```

Each profile needs its own listen port: use `--port`, or set it in ⚙ Settings
and lock/unlock to apply. Then exchange contact codes (🔑 button) and add each
other (+ next to *Direct messages*).

### Chatting across computers

* On a LAN it just works: your contact code contains your LAN IP and port.
* Over the internet, set your public IP / hostname in ⚙ Settings and forward
  the listen port on your router (or use a VPN such as WireGuard/Tailscale).
  Only one side needs to be reachable for a conversation to start.

### Running a dedicated server

```bash
./target/release/gc-server init --dir ./my-community --name "My Community" --public-addr chat.example.org:7800
```

This prints an invite code (`gcs1:…`). **Save it** — it contains the
community's end-to-end content key, which the server deliberately does not
store. The first person to join becomes the owner.

```bash
./target/release/gc-server run --dir ./my-community --listen 0.0.0.0:7800
```

Other commands: `gc-server info --dir …` and `gc-server algorithms`.

## Security design

| Layer | Mechanism |
|---|---|
| Identity | Ed25519 key pair generated locally. Your public key *is* your ID. |
| Transport | Noise **XX** handshake (X25519, mutual authentication, forward secrecy, identity hiding). |
| Identity binding | After the handshake each side signs *(role, its Noise static key, handshake hash)* with its Ed25519 key — binds the long-term identity to this exact session. |
| Key pinning | Contacts added from a contact code, and servers joined from an invite, are pinned: a different key on the other end aborts the connection (“possible interception”). |
| Negotiation | The suite offer/choice is fed into the Noise prologue, so a man-in-the-middle cannot downgrade the algorithm. |
| Replay / reordering | Noise transport nonces are implicit per direction; replayed, dropped or reordered frames break decryption. |
| Server content | Channel messages are encrypted with a per-channel key derived (HKDF-SHA256) from the community content key, and signed by the author. The server cannot read, alter, forge or move messages between channels. |
| At rest | Argon2id (64 MiB, 3 passes) → XChaCha20-Poly1305; header (incl. KDF params) authenticated. Files written `0600`, atomically. |
| Memory | Secret keys are zeroized on drop. |
| Abuse limits | Frame size caps, message size caps, handshake timeouts, per-connection rate limiting, connection limits on servers. |

### Modular cryptography

All algorithm choices live in `crates/gc-core/src/crypto/`:

* **Transport suites** (`TRANSPORT_SUITES`), negotiated per connection:
  * `noise-xx-25519-chachapoly-blake2b` (default)
  * `noise-xx-25519-aesgcm-sha512`
  * `noise-xx-25519-chachapoly-sha256`
* **Message ciphers** (`MessageCipher` trait), recorded in every sealed message
  so history stays readable when the default changes:
  * `xchacha20poly1305` (default), `chacha20poly1305`, `aes256gcm`

To add an algorithm, implement `MessageCipher` (or add a Noise suite entry)
and register it; nothing else refers to concrete algorithms. Users can
enable/disable and reorder suites in ⚙ Settings; server operators can restrict
them with `gc-server run --suites …`.

### What is *not* protected (yet) — honest limitations

* **Metadata.** Peers see each other's IP addresses. A community server knows
  members' public keys, display names, channel names, and message timing/size.
* **Server forward secrecy.** Community content uses a static content key from
  the invite. Anyone with the invite can read the server's history, and
  removing a member does not rotate the key. (Planned: MLS-based group keys.)
* **Group membership** of P2P groups is controlled by the group's creator only.
* **No offline relay for P2P.** Direct and group messages are delivered when
  both sides are online at the same time (they are queued and retried).
* **Not audited.** The building blocks (Noise via `snow`, RustCrypto, dalek)
  are well-reviewed, but this application has not had an independent audit.

## Project layout

```
crates/
  gc-core/     protocol, crypto, identity, networking, server engine, vault
  gc-server/   headless dedicated server (CLI)
  gc-client/   desktop GUI (egui) + background network service
```

```bash
cargo test --workspace
```
