//! Authentic IBM Carbon 32x32 geometric vector iconography emitted directly into `DisplayList`.

use crate::display_list::DisplayList;
use crate::layout::Rect;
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
    ArrowLeft,
    ArrowRight,
    ChevronRight,
    ChevronDown,
    ChevronUp,
    Checkmark,
    Warning,
    Chip,
    Storage,
    Shield,
    /// IBM orbital / kinetic canvas icon (concentric ring + orbiting node)
    Orbit,
    /// IBM Carbon exit / logout icon (architectural doorway frame + right exit arrow)
    Exit,
    /// IBM Carbon install / package download icon (tray + downward arrow)
    Install,
    /// IBM Carbon terminal prompt icon (`>_` inside frame)
    Terminal,
    /// IBM Carbon Linux / container kernel stack icon
    Linux,
    /// IBM Carbon folder / file manager icon
    Folder,
    /// IBM Carbon layers / A/B slots & storage icon
    Layers,
}

/// Elastically morphs the top-left IBM Carbon menu icon between `☰` (`morph = 0.0`)
/// and `✕` (`morph = 1.0`) directly over the DisplayList.
pub fn draw_hamburger_morph(
    dl: &mut DisplayList,
    x: f32,
    y: f32,
    size: f32,
    morph: f32,
    color: Rgba,
) {
    let t = morph.clamp(0.0, 1.0);
    let s = size / 32.0;
    let sw = (2.2 * s).max(1.4);
    let lx0 = x + 6.0 * s;
    let lx1 = x + 26.0 * s;
    let cx = x + 16.0 * s;
    let cy = y + 16.0 * s;

    // Top bar morphs into '\' diagonal
    let top_y = y + 9.0 * s;
    let x_half = 8.5 * s;
    let t_x0 = lx0 + (cx - x_half - lx0) * t;
    let t_y0 = top_y + (cy - x_half - top_y) * t;
    let t_x1 = lx1 + (cx + x_half - lx1) * t;
    let t_y1 = top_y + (cy + x_half - top_y) * t;
    dl.stroke_line(t_x0, t_y0, t_x1, t_y1, sw, color);

    // Middle bar shrinks cleanly toward center and fades out
    let mid_alpha = (1.0 - t * 1.6).clamp(0.0, 1.0);
    if mid_alpha > 0.02 {
        let half_w = 10.0 * s * (1.0 - t * 0.7);
        let mid_col = color.with_alpha(((color.a as f32) * mid_alpha).round() as u8);
        dl.stroke_line(cx - half_w, cy, cx + half_w, cy, sw, mid_col);
    }

    // Bottom bar morphs into '/' diagonal
    let bot_y = y + 23.0 * s;
    let b_x0 = lx0 + (cx - x_half - lx0) * t;
    let b_y0 = bot_y + (cy + x_half - bot_y) * t;
    let b_x1 = lx1 + (cx + x_half - lx1) * t;
    let b_y1 = bot_y + (cy - x_half - bot_y) * t;
    dl.stroke_line(b_x0, b_y0, b_x1, b_y1, sw, color);
}

/// Emit a Carbon vector icon mapped from the canonical 32x32 IBM grid into `(x, y, size)`.
pub fn draw_icon(dl: &mut DisplayList, icon: CarbonIcon, x: f32, y: f32, size: f32, color: Rgba) {
    let s = size / 32.0;
    let sw = (2.0 * s).max(1.2);
    let tx = |vx: f32| x + vx * s;
    let ty = |vy: f32| y + vy * s;
    let rect = |dl: &mut DisplayList, rx: f32, ry: f32, rw: f32, rh: f32| {
        dl.stroke_rect(Rect::new(tx(rx), ty(ry), rw * s, rh * s), sw, color);
    };
    let line = |dl: &mut DisplayList, x0: f32, y0: f32, x1: f32, y1: f32| {
        dl.stroke_line(tx(x0), ty(y0), tx(x1), ty(y1), sw, color);
    };
    let poly = |dl: &mut DisplayList, raw: &[(f32, f32)], closed: bool| {
        let mut pts: Vec<(f32, f32)> = Vec::with_capacity(raw.len());
        for &(px, py) in raw {
            pts.push((tx(px), ty(py)));
        }
        dl.stroke_polyline(&pts, closed, sw, color);
    };

    match icon {
        CarbonIcon::Dashboard => {
            rect(dl, 4.0, 4.0, 10.0, 10.0);
            rect(dl, 18.0, 4.0, 10.0, 10.0);
            rect(dl, 4.0, 18.0, 10.0, 10.0);
            rect(dl, 18.0, 18.0, 10.0, 10.0);
        }
        CarbonIcon::Modules => {
            poly(
                dl,
                &[
                    (16.0, 4.0),
                    (27.0, 10.0),
                    (27.0, 22.0),
                    (16.0, 28.0),
                    (5.0, 22.0),
                    (5.0, 10.0),
                ],
                true,
            );
            poly(dl, &[(5.0, 10.0), (16.0, 16.0), (27.0, 10.0)], false);
            line(dl, 16.0, 16.0, 16.0, 28.0);
        }
        CarbonIcon::Rescue => {
            poly(
                dl,
                &[
                    (4.0, 8.0),
                    (13.0, 8.0),
                    (16.0, 11.0),
                    (28.0, 11.0),
                    (28.0, 25.0),
                    (4.0, 25.0),
                ],
                true,
            );
            line(dl, 16.0, 15.0, 16.0, 21.0);
            line(dl, 13.0, 18.0, 19.0, 18.0);
        }
        CarbonIcon::Settings => {
            line(dl, 4.0, 9.0, 11.0, 9.0);
            line(dl, 17.0, 9.0, 28.0, 9.0);
            rect(dl, 11.0, 6.0, 6.0, 6.0);

            line(dl, 4.0, 16.0, 19.0, 16.0);
            line(dl, 25.0, 16.0, 28.0, 16.0);
            rect(dl, 19.0, 13.0, 6.0, 6.0);

            line(dl, 4.0, 23.0, 9.0, 23.0);
            line(dl, 15.0, 23.0, 28.0, 23.0);
            rect(dl, 9.0, 20.0, 6.0, 6.0);
        }
        CarbonIcon::Contrast => {
            rect(dl, 5.0, 5.0, 22.0, 22.0);
            line(dl, 16.0, 5.0, 16.0, 27.0);
            line(dl, 16.0, 10.0, 27.0, 10.0);
            line(dl, 16.0, 16.0, 27.0, 16.0);
            line(dl, 16.0, 22.0, 27.0, 22.0);
        }
        CarbonIcon::Rotate => {
            poly(dl, &[(25.0, 11.0), (25.0, 6.0), (20.0, 6.0)], false);
            line(dl, 25.0, 6.0, 18.0, 13.0);
            poly(
                dl,
                &[
                    (26.0, 16.0),
                    (26.0, 25.0),
                    (7.0, 25.0),
                    (7.0, 9.0),
                    (14.0, 9.0),
                ],
                false,
            );
        }
        CarbonIcon::Power => {
            line(dl, 16.0, 4.0, 16.0, 16.0);
            poly(
                dl,
                &[
                    (10.0, 8.5),
                    (6.0, 14.0),
                    (6.0, 21.0),
                    (11.0, 26.0),
                    (21.0, 26.0),
                    (26.0, 21.0),
                    (26.0, 14.0),
                    (22.0, 8.5),
                ],
                false,
            );
        }
        CarbonIcon::ArrowLeft => {
            line(dl, 7.0, 16.0, 26.0, 16.0);
            poly(dl, &[(14.0, 9.0), (7.0, 16.0), (14.0, 23.0)], false);
        }
        CarbonIcon::ArrowRight => {
            line(dl, 6.0, 16.0, 25.0, 16.0);
            poly(dl, &[(18.0, 9.0), (25.0, 16.0), (18.0, 23.0)], false);
        }
        CarbonIcon::ChevronRight => {
            poly(dl, &[(12.0, 8.0), (20.0, 16.0), (12.0, 24.0)], false);
        }
        CarbonIcon::ChevronDown => {
            poly(dl, &[(8.0, 12.0), (16.0, 20.0), (24.0, 12.0)], false);
        }
        CarbonIcon::ChevronUp => {
            poly(dl, &[(8.0, 20.0), (16.0, 12.0), (24.0, 20.0)], false);
        }
        CarbonIcon::Checkmark => {
            poly(dl, &[(6.0, 16.5), (13.0, 23.5), (26.0, 9.5)], false);
        }
        CarbonIcon::Warning => {
            poly(dl, &[(16.0, 5.0), (28.0, 26.0), (4.0, 26.0)], true);
            line(dl, 16.0, 12.0, 16.0, 19.0);
            line(dl, 16.0, 22.0, 16.0, 23.5);
        }
        CarbonIcon::Chip => {
            rect(dl, 9.0, 9.0, 14.0, 14.0);
            rect(dl, 13.0, 13.0, 6.0, 6.0);
            for p in [12.0, 16.0, 20.0] {
                line(dl, p, 4.0, p, 9.0);
                line(dl, p, 23.0, p, 28.0);
                line(dl, 4.0, p, 9.0, p);
                line(dl, 23.0, p, 28.0, p);
            }
        }
        CarbonIcon::Storage => {
            rect(dl, 5.0, 6.0, 22.0, 8.0);
            rect(dl, 5.0, 18.0, 22.0, 8.0);
            line(dl, 9.0, 10.0, 11.0, 10.0);
            line(dl, 9.0, 22.0, 11.0, 22.0);
        }
        CarbonIcon::Shield => {
            poly(
                dl,
                &[
                    (16.0, 4.0),
                    (26.0, 8.0),
                    (26.0, 16.0),
                    (16.0, 28.0),
                    (6.0, 16.0),
                    (6.0, 8.0),
                ],
                true,
            );
            poly(dl, &[(11.5, 16.0), (14.8, 19.5), (21.0, 12.5)], false);
        }
        CarbonIcon::Orbit => {
            dl.stroke_circle(tx(16.0), ty(16.0), 10.5 * s, sw, color);
            dl.stroke_circle(tx(16.0), ty(16.0), 4.5 * s, sw * 0.85, color);
            dl.fill_circle(tx(23.5), ty(8.5), 2.5 * s, color);
        }
        CarbonIcon::Exit => {
            // Architectural left doorway C-frame + right-pointing exit arrow (IBM Carbon `logout`)
            poly(
                dl,
                &[(16.0, 5.0), (6.0, 5.0), (6.0, 27.0), (16.0, 27.0)],
                false,
            );
            line(dl, 13.0, 16.0, 26.0, 16.0);
            poly(dl, &[(21.0, 11.0), (26.0, 16.0), (21.0, 21.0)], false);
        }
        CarbonIcon::Install => {
            // IBM Carbon download / flash tray + crisp downward arrow
            line(dl, 16.0, 4.0, 16.0, 20.0);
            poly(dl, &[(10.0, 14.0), (16.0, 20.0), (22.0, 14.0)], false);
            poly(
                dl,
                &[(5.0, 21.0), (5.0, 27.0), (27.0, 27.0), (27.0, 21.0)],
                false,
            );
        }
        CarbonIcon::Terminal => {
            rect(dl, 4.0, 6.0, 24.0, 20.0);
            poly(dl, &[(9.0, 12.0), (14.0, 16.0), (9.0, 20.0)], false);
            line(dl, 16.0, 20.0, 23.0, 20.0);
        }
        CarbonIcon::Linux => {
            // Architectural IBM container/kernel layers icon
            poly(
                dl,
                &[(16.0, 4.0), (27.0, 10.0), (16.0, 16.0), (5.0, 10.0)],
                true,
            );
            poly(dl, &[(5.0, 16.0), (16.0, 22.0), (27.0, 16.0)], false);
            poly(dl, &[(5.0, 22.0), (16.0, 28.0), (27.0, 22.0)], false);
        }
        CarbonIcon::Folder => {
            poly(
                dl,
                &[
                    (4.0, 7.0),
                    (13.0, 7.0),
                    (16.0, 11.0),
                    (28.0, 11.0),
                    (28.0, 25.0),
                    (4.0, 25.0),
                ],
                true,
            );
        }
        CarbonIcon::Layers => {
            rect(dl, 5.0, 6.0, 22.0, 8.0);
            rect(dl, 5.0, 18.0, 22.0, 8.0);
            line(dl, 16.0, 6.0, 16.0, 14.0);
            line(dl, 16.0, 18.0, 16.0, 26.0);
        }
    }
}
