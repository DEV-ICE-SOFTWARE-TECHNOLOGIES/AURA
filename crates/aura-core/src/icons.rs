//! Authentic IBM Carbon 32x32 geometric vector iconography rendered via `tiny-skia`.

use tiny_skia::{LineCap, LineJoin, Paint, PathBuilder, Pixmap, Stroke, Transform};

use crate::theme::Rgba;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarbonIcon {
    Dashboard,
    Modules,
    Rescue,
    Settings,
    Contrast,
    Rotate,
    Power,
    ArrowRight,
    ChevronRight,
    Checkmark,
    Warning,
    Chip,
    Storage,
    Shield,
}

/// Draw a Carbon vector icon mapped from the canonical 32x32 IBM icon grid into `(x, y, size)`.
pub fn draw_icon(pix: &mut Pixmap, icon: CarbonIcon, x: f32, y: f32, size: f32, color: Rgba) {
    let mut pb = PathBuilder::new();
    match icon {
        CarbonIcon::Dashboard => {
            // IBM Carbon dashboard grid (4 crisp rectangles)
            add_rect(&mut pb, 4.0, 4.0, 10.0, 10.0);
            add_rect(&mut pb, 18.0, 4.0, 10.0, 10.0);
            add_rect(&mut pb, 4.0, 18.0, 10.0, 10.0);
            add_rect(&mut pb, 18.0, 18.0, 10.0, 10.0);
        }
        CarbonIcon::Modules => {
            // IBM Carbon isometric cube
            pb.move_to(16.0, 4.0);
            pb.line_to(27.0, 10.0);
            pb.line_to(27.0, 22.0);
            pb.line_to(16.0, 28.0);
            pb.line_to(5.0, 22.0);
            pb.line_to(5.0, 10.0);
            pb.close();
            pb.move_to(5.0, 10.0);
            pb.line_to(16.0, 16.0);
            pb.line_to(27.0, 10.0);
            pb.move_to(16.0, 16.0);
            pb.line_to(16.0, 28.0);
        }
        CarbonIcon::Rescue => {
            // IBM Carbon folder / storage rescue
            pb.move_to(4.0, 8.0);
            pb.line_to(13.0, 8.0);
            pb.line_to(16.0, 11.0);
            pb.line_to(28.0, 11.0);
            pb.line_to(28.0, 25.0);
            pb.line_to(4.0, 25.0);
            pb.close();
            pb.move_to(16.0, 15.0);
            pb.line_to(16.0, 21.0);
            pb.move_to(13.0, 18.0);
            pb.line_to(19.0, 18.0);
        }
        CarbonIcon::Settings => {
            // IBM Carbon settings sliders (3 horizontal rails + knobs)
            pb.move_to(4.0, 9.0);
            pb.line_to(11.0, 9.0);
            pb.move_to(17.0, 9.0);
            pb.line_to(28.0, 9.0);
            add_rect(&mut pb, 11.0, 6.0, 6.0, 6.0);

            pb.move_to(4.0, 16.0);
            pb.line_to(19.0, 16.0);
            pb.move_to(25.0, 16.0);
            pb.line_to(28.0, 16.0);
            add_rect(&mut pb, 19.0, 13.0, 6.0, 6.0);

            pb.move_to(4.0, 23.0);
            pb.line_to(9.0, 23.0);
            pb.move_to(15.0, 23.0);
            pb.line_to(28.0, 23.0);
            add_rect(&mut pb, 9.0, 20.0, 6.0, 6.0);
        }
        CarbonIcon::Contrast => {
            // IBM Carbon contrast square + diagonal split
            add_rect(&mut pb, 5.0, 5.0, 22.0, 22.0);
            pb.move_to(16.0, 5.0);
            pb.line_to(16.0, 27.0);
            pb.move_to(16.0, 10.0);
            pb.line_to(27.0, 10.0);
            pb.move_to(16.0, 16.0);
            pb.line_to(27.0, 16.0);
            pb.move_to(16.0, 22.0);
            pb.line_to(27.0, 22.0);
        }
        CarbonIcon::Rotate => {
            // IBM Carbon rotate-clockwise-alt
            pb.move_to(25.0, 11.0);
            pb.line_to(25.0, 6.0);
            pb.line_to(20.0, 6.0);
            pb.move_to(25.0, 6.0);
            pb.line_to(18.0, 13.0);
            pb.move_to(26.0, 16.0);
            pb.line_to(26.0, 25.0);
            pb.line_to(7.0, 25.0);
            pb.line_to(7.0, 9.0);
            pb.line_to(14.0, 9.0);
        }
        CarbonIcon::Power => {
            pb.move_to(16.0, 4.0);
            pb.line_to(16.0, 16.0);
            pb.move_to(10.0, 8.5);
            pb.line_to(6.0, 14.0);
            pb.line_to(6.0, 21.0);
            pb.line_to(11.0, 26.0);
            pb.line_to(21.0, 26.0);
            pb.line_to(26.0, 21.0);
            pb.line_to(26.0, 14.0);
            pb.line_to(22.0, 8.5);
        }
        CarbonIcon::ArrowRight => {
            pb.move_to(6.0, 16.0);
            pb.line_to(25.0, 16.0);
            pb.move_to(18.0, 9.0);
            pb.line_to(25.0, 16.0);
            pb.line_to(18.0, 23.0);
        }
        CarbonIcon::ChevronRight => {
            pb.move_to(12.0, 8.0);
            pb.line_to(20.0, 16.0);
            pb.line_to(12.0, 24.0);
        }
        CarbonIcon::Checkmark => {
            pb.move_to(6.0, 16.5);
            pb.line_to(13.0, 23.5);
            pb.line_to(26.0, 9.5);
        }
        CarbonIcon::Warning => {
            pb.move_to(16.0, 5.0);
            pb.line_to(28.0, 26.0);
            pb.line_to(4.0, 26.0);
            pb.close();
            pb.move_to(16.0, 12.0);
            pb.line_to(16.0, 19.0);
            pb.move_to(16.0, 22.0);
            pb.line_to(16.0, 23.5);
        }
        CarbonIcon::Chip => {
            add_rect(&mut pb, 9.0, 9.0, 14.0, 14.0);
            add_rect(&mut pb, 13.0, 13.0, 6.0, 6.0);
            for p in [12.0, 16.0, 20.0] {
                pb.move_to(p, 4.0);
                pb.line_to(p, 9.0);
                pb.move_to(p, 23.0);
                pb.line_to(p, 28.0);
                pb.move_to(4.0, p);
                pb.line_to(9.0, p);
                pb.move_to(23.0, p);
                pb.line_to(28.0, p);
            }
        }
        CarbonIcon::Storage => {
            add_rect(&mut pb, 5.0, 6.0, 22.0, 8.0);
            add_rect(&mut pb, 5.0, 18.0, 22.0, 8.0);
            pb.move_to(9.0, 10.0);
            pb.line_to(11.0, 10.0);
            pb.move_to(9.0, 22.0);
            pb.line_to(11.0, 22.0);
        }
        CarbonIcon::Shield => {
            pb.move_to(16.0, 4.0);
            pb.line_to(26.0, 8.0);
            pb.line_to(26.0, 16.0);
            pb.line_to(16.0, 28.0);
            pb.line_to(6.0, 16.0);
            pb.line_to(6.0, 8.0);
            pb.close();
            pb.move_to(11.5, 16.0);
            pb.line_to(14.8, 19.5);
            pb.line_to(21.0, 12.5);
        }
    }

    let Some(path) = pb.finish() else {
        return;
    };
    let scale = size / 32.0;
    let xf = Transform::from_scale(scale, scale).post_translate(x, y);
    let mut paint = Paint::default();
    paint.set_color(color.to_skia());
    paint.anti_alias = true;
    let stroke = Stroke {
        width: 2.0,
        line_cap: LineCap::Square,
        line_join: LineJoin::Miter,
        ..Stroke::default()
    };
    pix.stroke_path(&path, &paint, &stroke, xf, None);
}

fn add_rect(pb: &mut PathBuilder, x: f32, y: f32, w: f32, h: f32) {
    pb.move_to(x, y);
    pb.line_to(x + w, y);
    pb.line_to(x + w, y + h);
    pb.line_to(x, y + h);
    pb.close();
}
