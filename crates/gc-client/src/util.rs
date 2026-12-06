use gc_core::identity::UserId;

/// Best-effort guess of this machine's LAN address. No packets are sent:
/// connecting a UDP socket only selects a route.
pub fn guess_lan_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?; // TEST-NET-1, never routed anywhere real
    Some(s.local_addr().ok()?.ip().to_string())
}

pub fn format_time(ts_millis: i64) -> String {
    use chrono::{Local, TimeZone};
    let Some(t) = Local.timestamp_millis_opt(ts_millis).single() else {
        return String::new();
    };
    let now = Local::now();
    if t.date_naive() == now.date_naive() {
        t.format("%H:%M").to_string()
    } else {
        t.format("%Y-%m-%d %H:%M").to_string()
    }
}

/// A stable colour for a user, derived from their key.
pub fn user_color(id: &UserId) -> eframe::egui::Color32 {
    const PALETTE: [(u8, u8, u8); 8] = [
        (0x4f, 0xc3, 0xb3),
        (0xf2, 0x8c, 0x5b),
        (0x8c, 0x9e, 0xff),
        (0xe8, 0x6f, 0xa8),
        (0xd9, 0xc1, 0x4a),
        (0x6c, 0xc8, 0x6a),
        (0x5d, 0xb2, 0xf0),
        (0xc0, 0x84, 0xf0),
    ];
    let (r, g, b) = PALETTE[(id.0[0] as usize) % PALETTE.len()];
    eframe::egui::Color32::from_rgb(r, g, b)
}
