//! Stores the main window's normal bounds in virtual desktop coordinates.

use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{HWND, RECT},
    Graphics::Gdi::{
        GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromRect,
    },
    UI::{
        HiDpi::GetDpiForWindow,
        WindowsAndMessaging::{GetWindowRect, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos},
    },
};
use winit::{
    dpi::{LogicalSize, PhysicalSize},
    raw_window_handle::{HasWindowHandle, RawWindowHandle},
    window::Window,
};

const BASE_DPI: u32 = 96;
const MIN_CLIENT: LogicalSize<u32> = LogicalSize::new(760, 520);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Bounds {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    dpi: u32,
}

impl Bounds {
    fn sensible(self) -> bool {
        (-1_000_000..=1_000_000).contains(&self.x)
            && (-1_000_000..=1_000_000).contains(&self.y)
            && (1..=32_768).contains(&self.width)
            && (1..=32_768).contains(&self.height)
            && (48..=960).contains(&self.dpi)
    }

    fn rect(self) -> RECT {
        RECT {
            left: self.x,
            top: self.y,
            right: self.x.saturating_add(self.width),
            bottom: self.y.saturating_add(self.height),
        }
    }
}

pub(super) struct WindowPlacement {
    file: PathBuf,
    saved: Option<Bounds>,
    normal: Option<Bounds>,
}

impl WindowPlacement {
    pub fn load(settings: &Path) -> Self {
        let file = settings.with_file_name("window-placement.json");
        let saved = File::open(&file).ok().and_then(|input| {
            let mut data = Vec::new();
            input.take(4096).read_to_end(&mut data).ok()?;
            serde_json::from_slice::<Bounds>(&data)
                .ok()
                .filter(|bounds| bounds.sensible())
        });
        Self {
            file,
            saved,
            normal: saved,
        }
    }

    pub fn restore(&self, window: &Window) {
        let Some(hwnd) = window_handle(window) else {
            return;
        };
        let Some(initial) = window_bounds(hwnd) else {
            return;
        };
        let wanted = self.normal.unwrap_or(initial);
        let target = nearest_monitor(&wanted.rect());
        let Some(work) = work_area(target) else {
            return;
        };
        if nearest_monitor(&initial.rect()) != target {
            // Move the hidden window across the DPI boundary before sizing it.
            set_bounds(
                hwnd,
                Bounds {
                    x: work.left,
                    y: work.top,
                    width: (work.right - work.left).min(640),
                    height: (work.bottom - work.top).min(480),
                    dpi: initial.dpi,
                },
            );
        }
        let Some(current) = window_bounds(hwnd) else {
            return;
        };
        let inner = window.inner_size();
        let chrome = (
            (current.width - inner.width as i32).max(0),
            (current.height - inner.height as i32).max(0),
        );
        let minimum = min_client_size(&work, chrome, current.dpi);
        let minimum_logical: LogicalSize<f64> =
            minimum.to_logical(f64::from(current.dpi) / f64::from(BASE_DPI));
        window.set_min_inner_size(Some(minimum_logical));
        let fitted = fit(wanted, &work, minimum, chrome, current.dpi);
        if fitted != current {
            set_bounds(hwnd, fitted);
        }
    }

    pub fn observe(&mut self, window: &Window) {
        if window.is_visible() != Some(true)
            || window.is_minimized() == Some(true)
            || window.is_maximized()
        {
            return;
        }
        let Some(bounds) = window_handle(window).and_then(window_bounds) else {
            return;
        };
        if let Some(work) = work_area(nearest_monitor(&bounds.rect()))
            && bounds.x < work.right
            && bounds.y >= work.top - 8
            && bounds.y < work.bottom - 24
            && bounds.rect().right > work.left
        {
            self.normal = Some(bounds);
        }
    }

    pub fn save(&mut self) -> io::Result<()> {
        let Some(bounds) = self.normal.filter(|bounds| Some(*bounds) != self.saved) else {
            return Ok(());
        };
        let parent = self
            .file
            .parent()
            .ok_or_else(|| io::Error::other("Missing profile path"))?;
        let mut output = tempfile::NamedTempFile::new_in(parent)?;
        output.write_all(&serde_json::to_vec(&bounds)?)?;
        output.as_file().sync_all()?;
        output.persist(&self.file).map_err(|error| error.error)?;
        self.saved = Some(bounds);
        Ok(())
    }
}

fn min_client_size(work: &RECT, chrome: (i32, i32), dpi: u32) -> PhysicalSize<u32> {
    let minimum: PhysicalSize<u32> = MIN_CLIENT.to_physical(f64::from(dpi) / f64::from(BASE_DPI));
    PhysicalSize::new(
        minimum
            .width
            .min((work.right - work.left - chrome.0).max(1) as u32),
        minimum
            .height
            .min((work.bottom - work.top - chrome.1).max(1) as u32),
    )
}

fn fit(
    wanted: Bounds,
    work: &RECT,
    minimum: PhysicalSize<u32>,
    chrome: (i32, i32),
    dpi: u32,
) -> Bounds {
    let scale = |extent| {
        ((i64::from(extent) * i64::from(dpi) + i64::from(wanted.dpi / 2)) / i64::from(wanted.dpi))
            as i32
    };
    let width = scale(wanted.width)
        .max(minimum.width as i32 + chrome.0)
        .min(work.right - work.left);
    let height = scale(wanted.height)
        .max(minimum.height as i32 + chrome.1)
        .min(work.bottom - work.top);
    Bounds {
        x: wanted.x.clamp(work.left, work.right - width),
        y: wanted.y.clamp(work.top, work.bottom - height),
        width,
        height,
        dpi,
    }
}

fn window_handle(window: &Window) -> Option<HWND> {
    let RawWindowHandle::Win32(handle) = window.window_handle().ok()?.as_raw() else {
        return None;
    };
    Some(handle.hwnd.get() as HWND)
}

fn window_bounds(hwnd: HWND) -> Option<Bounds> {
    let mut rect = RECT::default();
    // The caller borrows the live winit window for the duration of this query.
    let (read, dpi) = unsafe { (GetWindowRect(hwnd, &raw mut rect), GetDpiForWindow(hwnd)) };
    let bounds = Bounds {
        x: rect.left,
        y: rect.top,
        width: rect.right - rect.left,
        height: rect.bottom - rect.top,
        dpi,
    };
    (read != 0 && bounds.sensible()).then_some(bounds)
}

fn work_area(monitor: HMONITOR) -> Option<RECT> {
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // The work area from GetMonitorInfo excludes reserved taskbar space.
    let read = unsafe { GetMonitorInfoW(monitor, &raw mut info) };
    let work = info.rcWork;
    (read != 0 && work.right > work.left && work.bottom > work.top).then_some(work)
}

fn nearest_monitor(bounds: &RECT) -> HMONITOR {
    // Win32 accepts a borrowed RECT in virtual desktop coordinates.
    unsafe { MonitorFromRect(bounds, MONITOR_DEFAULTTONEAREST) }
}

fn set_bounds(hwnd: HWND, bounds: Bounds) {
    // The caller owns the window. Keep z-order and activation unchanged.
    unsafe {
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            bounds.x,
            bounds.y,
            bounds.width,
            bounds.height,
            SWP_NOACTIVATE | SWP_NOZORDER,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_a_negative_monitor_and_scales_when_dpi_changes() {
        let work = RECT {
            left: -1920,
            top: 0,
            right: 0,
            bottom: 1040,
        };
        let min = PhysicalSize::new(760, 520);
        let saved = Bounds {
            x: -1600,
            y: 120,
            width: 900,
            height: 630,
            dpi: 96,
        };
        let bounds = fit(saved, &work, min, (16, 39), 144);
        assert_eq!(
            bounds,
            Bounds {
                x: -1600,
                y: 95,
                width: 1350,
                height: 945,
                dpi: 144
            }
        );
    }

    #[test]
    fn fits_an_oversized_window_from_a_removed_monitor() {
        let work = RECT {
            left: 0,
            top: 40,
            right: 800,
            bottom: 600,
        };
        let min = min_client_size(&work, (16, 39), 96);
        let saved = Bounds {
            x: -2400,
            y: i32::MIN,
            width: 1300,
            height: 760,
            dpi: 96,
        };
        assert_eq!(
            fit(saved, &work, min, (16, 39), 96),
            Bounds {
                x: 0,
                y: 40,
                width: 800,
                height: 560,
                dpi: 96
            }
        );
    }
}
