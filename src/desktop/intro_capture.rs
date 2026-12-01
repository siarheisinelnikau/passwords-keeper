//! Saves timestamped frames presented by a diagnostic launch.

use std::{
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::mpsc::{self, SyncSender, TrySendError},
    thread::{self, JoinHandle},
    time::Instant,
};

struct Frame {
    elapsed_us: u128,
    size: winit::dpi::PhysicalSize<u32>,
    pixels: Vec<u8>,
    handoff: bool,
}

pub struct Capture {
    sender: SyncSender<Frame>,
    worker: JoinHandle<io::Result<()>>,
    first: Option<Instant>,
}

impl Capture {
    pub fn start(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir(&directory)?;
        let manifest = File::create(directory.join("frames.tsv"))?;
        let (sender, receiver) = mpsc::sync_channel::<Frame>(6);
        let worker = thread::Builder::new()
            .name("intro-capture".into())
            .spawn(move || {
                let mut manifest = BufWriter::new(manifest);
                for (number, frame) in receiver.into_iter().enumerate() {
                    write_frame(&directory, &mut manifest, number, frame)?;
                }
                manifest.flush()
            })?;
        Ok(Self {
            sender,
            worker,
            first: None,
        })
    }

    pub fn record(
        &mut self,
        at: Instant,
        size: winit::dpi::PhysicalSize<u32>,
        pixels: Vec<u8>,
        handoff: bool,
    ) -> io::Result<()> {
        let first = *self.first.get_or_insert(at);
        let frame = Frame {
            elapsed_us: at.duration_since(first).as_micros(),
            size,
            pixels,
            handoff,
        };
        if handoff {
            self.sender.send(frame).map_err(io::Error::other)
        } else {
            // An opt-in recording can omit a frame if storage is slow. The timestamps
            // keep playback at the original cadence without blocking the renderer.
            match self.sender.try_send(frame) {
                Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
                Err(error) => Err(io::Error::other(error)),
            }
        }
    }

    pub fn finish(self) -> io::Result<()> {
        drop(self.sender);
        self.worker
            .join()
            .map_err(|_| io::Error::other("Frame recorder stopped unexpectedly"))?
    }
}

fn write_frame(
    directory: &Path,
    manifest: &mut BufWriter<File>,
    number: usize,
    frame: Frame,
) -> io::Result<()> {
    let name = format!("{number:03}.bgra");
    fs::write(directory.join(&name), &frame.pixels)?;
    writeln!(
        manifest,
        "{}\t{}\t{}\t{}\t{}",
        frame.elapsed_us, frame.size.width, frame.size.height, frame.handoff, name,
    )
}
