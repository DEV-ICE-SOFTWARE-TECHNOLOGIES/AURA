use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use tiny_skia::Pixmap;

use crate::{DisplayBackend, PlatformError};

/// Headless display backend that stores the latest rendered frame in RAM and exports crisp PNGs.
pub struct HeadlessDisplay {
    width: u32,
    height: u32,
    last_frame: Option<Pixmap>,
}

impl HeadlessDisplay {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            last_frame: None,
        }
    }

    pub fn last_frame(&self) -> Option<&Pixmap> {
        self.last_frame.as_ref()
    }
}

impl DisplayBackend for HeadlessDisplay {
    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn present(&mut self, frame: &Pixmap) -> Result<(), PlatformError> {
        self.last_frame = Some(frame.clone());
        Ok(())
    }
}

/// Save a `tiny_skia::Pixmap` (premultiplied RGBA8888) as a standard straight-alpha PNG file.
pub fn save_pixmap_png(frame: &Pixmap, path: impl AsRef<Path>) -> Result<(), PlatformError> {
    let file = File::create(path)?;
    let writer = BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, frame.width(), frame.height());
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);

    let mut png_writer = encoder.write_header()?;
    let src = frame.data();
    let mut straight = Vec::with_capacity(src.len());
    for px in src.as_chunks::<4>().0 {
        let a = px[3];
        if a == 255 || a == 0 {
            straight.extend_from_slice(px);
        } else {
            let af = a as f32 / 255.0;
            straight.push(((px[0] as f32 / af).min(255.0)) as u8);
            straight.push(((px[1] as f32 / af).min(255.0)) as u8);
            straight.push(((px[2] as f32 / af).min(255.0)) as u8);
            straight.push(a);
        }
    }
    png_writer.write_image_data(&straight)?;
    Ok(())
}
