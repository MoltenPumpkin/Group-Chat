//! GroupChat desktop client.
//!
//! Run several independent profiles on one machine (handy for testing) with
//! `groupchat --profile alice` / `groupchat --profile bob --port 7778`.

mod app;
mod net;
mod profile;
mod theme;
mod util;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let mut profile = std::env::var("GROUPCHAT_PROFILE").unwrap_or_else(|_| "default".into());
    let mut port: Option<u16> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--profile" | "-p" => profile = args.next().unwrap_or(profile),
            "--port" => port = args.next().and_then(|p| p.parse().ok()),
            "--help" | "-h" => {
                println!("Usage: groupchat [--profile NAME] [--port PORT]");
                return Ok(());
            }
            _ => {}
        }
    }
    let profile: String = profile.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    let profile = if profile.is_empty() { "default".to_string() } else { profile };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(format!("GroupChat — {profile}"))
            .with_app_id("groupchat")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([820.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "GroupChat",
        options,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(app::App::new(profile, port)))
        }),
    )
}
