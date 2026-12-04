//! Captures the real views through the CPU renderer using an in-memory demo.

use super::{App, Event, Response, Settings, SplashMoment};
use egui_software_backend::{BufferMutRef, ColorFieldOrder, EguiSoftwareRender};
use flate2::{Compression, Crc, write::ZlibEncoder};
use passwords_keeper::vault::{Catalog, EntryDraft, EntrySummary, GroupSummary};
use std::{fs, io::Write, path::Path, sync::mpsc, time::Duration};
use uuid::Uuid;

#[test]
#[ignore = "opt-in screenshot capture with PASSWORDS_KEEPER_CAPTURE_DIR"]
fn capture_screens() {
    let output = std::env::var_os("PASSWORDS_KEEPER_CAPTURE_DIR").unwrap();
    let dir = Path::new(&output);
    fs::create_dir_all(dir).unwrap();
    for (name, width, height, dark, splash) in [
        ("launch-start", 1160, 780, true, Some(480)),
        ("launch", 1160, 780, true, Some(1000)),
        ("launch-handoff", 1160, 780, true, Some(1550)),
        ("home", 1160, 780, true, None),
        ("vault", 1160, 780, true, None),
        ("settings", 980, 740, false, None),
    ] {
        let ctx = egui::Context::default();
        let (sender, _commands) = mpsc::channel();
        let prefs = Settings {
            dark,
            startup_updates: false,
            reduced_motion: true,
            ..Default::default()
        };
        let mut app = App::new(sender, prefs);
        match name {
            "vault" => populate_vault(&mut app, &ctx),
            "settings" => app.settings_open = true,
            _ => {}
        }
        let mut renderer = EguiSoftwareRender::new(ColorFieldOrder::Bgra);
        let mut pixels = vec![[0; 4]; width * height];
        // The first pass loads fonts and textures. Later passes settle window sizing.
        for frame in 0..3 {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width as f32, height as f32),
                    )),
                    time: Some(f64::from(frame) * 0.1),
                    ..Default::default()
                },
                |ctx| {
                    if let Some(millis) = splash {
                        app.show_splash(
                            ctx,
                            SplashMoment::new(Duration::from_millis(millis), None),
                        );
                    } else {
                        app.show(ctx);
                    }
                },
            );
            renderer.render(
                &mut BufferMutRef::new(&mut pixels, width, height),
                &ctx.tessellate(output.shapes, output.pixels_per_point),
                &output.textures_delta,
                output.pixels_per_point,
            );
        }
        write_png(&dir.join(format!("{name}.png")), width, height, &pixels);
    }
}

fn populate_vault(app: &mut App, ctx: &egui::Context) {
    let group = Uuid::from_u128(1);
    let id = Uuid::from_u128(2);
    let draft = EntryDraft {
        id: Some(id),
        group,
        title: "Illustration archive".into(),
        username: "studio@example.test".into(),
        password: "example-fixture".into(),
        url: "https://studio.example.test".into(),
        notes: "Sample record for the local vault.".into(),
        attachments: Vec::new(),
    };
    let catalog = Catalog {
        groups: vec![GroupSummary {
            id: group,
            name: "Studio".into(),
            depth: 0,
        }],
        entries: vec![EntrySummary {
            id,
            group,
            title: draft.title.clone(),
            username: draft.username.clone(),
            url: draft.url.clone(),
        }],
        dirty: false,
    };
    app.event(
        Event::Worker(Response::Opened {
            catalog,
            path: "Studio.kdbx".into(),
            draft: None,
        }),
        ctx,
    );
    app.event(Event::Worker(Response::Entry(draft)), ctx);
}

fn write_png(path: &Path, width: usize, height: usize, pixels: &[[u8; 4]]) {
    fn chunk(image: &mut Vec<u8>, kind: &[u8; 4], bytes: &[u8]) {
        let mut crc = Crc::new();
        crc.update(kind);
        crc.update(bytes);
        image.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        image.extend_from_slice(kind);
        image.extend_from_slice(bytes);
        image.extend_from_slice(&crc.sum().to_be_bytes());
    }
    let mut image = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = [0; 13];
    header[..4].copy_from_slice(&(width as u32).to_be_bytes());
    header[4..8].copy_from_slice(&(height as u32).to_be_bytes());
    header[8..10].copy_from_slice(&[8, 2]);
    chunk(&mut image, b"IHDR", &header);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    let mut scanline = Vec::with_capacity(width * 3 + 1);
    for line in pixels.chunks_exact(width) {
        scanline.clear();
        scanline.push(0);
        for &[blue, green, red, _] in line {
            scanline.extend_from_slice(&[red, green, blue]);
        }
        encoder.write_all(&scanline).unwrap();
    }
    chunk(&mut image, b"IDAT", &encoder.finish().unwrap());
    chunk(&mut image, b"IEND", &[]);
    fs::write(path, image).unwrap();
}
