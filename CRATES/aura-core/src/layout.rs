use serde::{Deserialize, Serialize};

/// Axis-aligned pixel rectangle for IBM 2x Grid layout & exact hit-testing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }

    pub fn inset(&self, pad: f32) -> Self {
        Self {
            x: self.x + pad,
            y: self.y + pad,
            w: (self.w - pad * 2.0).max(0.0),
            h: (self.h - pad * 2.0).max(0.0),
        }
    }
}

/// Supported live display orientations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Rotation {
    #[default]
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

impl Rotation {
    pub const ALL: [Rotation; 4] = [
        Rotation::Deg0,
        Rotation::Deg90,
        Rotation::Deg180,
        Rotation::Deg270,
    ];

    pub fn next(self) -> Self {
        match self {
            Rotation::Deg0 => Rotation::Deg90,
            Rotation::Deg90 => Rotation::Deg180,
            Rotation::Deg180 => Rotation::Deg270,
            Rotation::Deg270 => Rotation::Deg0,
        }
    }

    pub fn degrees(self) -> u16 {
        match self {
            Rotation::Deg0 => 0,
            Rotation::Deg90 => 90,
            Rotation::Deg180 => 180,
            Rotation::Deg270 => 270,
        }
    }

    pub fn from_degrees(d: u16) -> Option<Self> {
        match d % 360 {
            0 => Some(Rotation::Deg0),
            90 => Some(Rotation::Deg90),
            180 => Some(Rotation::Deg180),
            270 => Some(Rotation::Deg270),
            _ => None,
        }
    }

    pub fn is_swapped(self) -> bool {
        matches!(self, Rotation::Deg90 | Rotation::Deg270)
    }
}

/// Responsive IBM Carbon viewport classification covering all display shapes & orientations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewportClass {
    /// Phones in portrait (e.g. Pixel 7 Pro 1440x3120) -> Hamburger Overlay SideNav Drawer (zero bottom bar).
    CompactPortrait,
    /// Phones rotated to landscape (e.g. 3120x1440) -> Docked Left Carbon SideNav + 2-col Grid.
    CompactLandscape,
    /// Unfolded foldables / small tablets (e.g. 2208x1840) -> Docked Left Carbon SideNav + 2-col Grid.
    MediumFoldable,
    /// Large tablets / desktop (e.g. 2560x1600) -> Docked 232dp Carbon SideNav + Master-Detail.
    ExpandedTablet,
}

/// Placement of primary shell navigation derived from [`ViewportClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPlacement {
    /// Portrait: overlay drawer from the left triggered via `☰` or left-edge swipe (no bottom bar).
    OverlayDrawer,
    /// Landscape / Foldable / Tablet / USB-C Desktop: permanently docked left Carbon SideNav.
    DockedSideNav,
}

/// Computed IBM 2x Grid shell metrics scaled dynamically for any display shape & density.
#[derive(Debug, Clone, Copy)]
pub struct ShellMetrics {
    pub width: u32,
    pub height: u32,
    /// Pixels per logical IBM dp (1 mini-unit = 8 * dp).
    pub dp: f32,
    pub unit: f32,
    pub viewport: ViewportClass,
    pub nav_placement: NavPlacement,
    /// Number of metric columns inside the 2x Grid content area (2, 3, or 4).
    pub grid_cols: usize,
    /// Whether views like Modules render a side-by-side Master-Detail inspector.
    pub split_detail: bool,
    pub top_bar: Rect,
    /// Permanent, non-spoofable Trust Bar directly beneath `top_bar`.
    pub trust_bar: Rect,
    /// Left-aligned `☰ ↔ ✕` menu button inside `top_bar`.
    pub top_menu_btn: Rect,
    /// SideNav panel rect (docked on the left or full-height overlay drawer when open).
    pub nav_bar: Rect,
    pub content_viewport: Rect,
    pub top_canvas_btn: Rect,
    pub top_theme_btn: Rect,
    pub top_rotate_btn: Rect,
    pub top_exit_btn: Rect,
}

impl ShellMetrics {
    pub fn compute(width: u32, height: u32, user_scale: f32) -> Self {
        Self::compute_with_kiosk(width, height, user_scale, false)
    }

    /// Compute responsive shell metrics; when `kiosk` is true, hides SideNav & menu button
    /// so the entire body viewport belongs to the focused 4-Step Installer Wizard.
    pub fn compute_with_kiosk(width: u32, height: u32, user_scale: f32, kiosk: bool) -> Self {
        let w = width.max(320) as f32;
        let h = height.max(320) as f32;
        let short = w.min(h);
        // Baseline: 412dp phone width -> 3.495px/dp on 1440px QHD+, ~2.62px/dp on 1080p, ~2.0px/dp on tablets.
        let base_dp = if short >= 1500.0 && w.max(h) / short < 1.75 {
            // Tablet / unfolded foldable high-res panel
            (short / 760.0).clamp(1.25, 3.2)
        } else {
            (short / 412.0).clamp(0.85, 4.2)
        };
        let dp = (base_dp * user_scale.clamp(0.8, 1.3)).max(0.75);
        let unit = (8.0 * dp).round(); // IBM 8dp mini-unit

        let w_dp = w / dp;
        let h_dp = h / dp;

        let viewport = if w_dp >= 960.0 && h_dp >= 540.0 {
            ViewportClass::ExpandedTablet
        } else if w_dp >= 580.0 && h_dp >= 480.0 {
            ViewportClass::MediumFoldable
        } else if w > h {
            ViewportClass::CompactLandscape
        } else {
            ViewportClass::CompactPortrait
        };

        let nav_placement = match viewport {
            ViewportClass::CompactPortrait => NavPlacement::OverlayDrawer,
            ViewportClass::CompactLandscape
            | ViewportClass::MediumFoldable
            | ViewportClass::ExpandedTablet => NavPlacement::DockedSideNav,
        };

        let top_h = match viewport {
            ViewportClass::CompactLandscape => (44.0 * dp).round(),
            _ => (48.0 * dp).round(),
        };
        let top_bar = Rect::new(0.0, 0.0, w, top_h);
        let trust_h = (22.0 * dp).round();
        let trust_bar = Rect::new(0.0, top_h, w, trust_h);
        let body_y = top_h + trust_h;
        let body_h = (h - body_y).max(100.0);
        let top_menu_btn = if kiosk {
            Rect::new(0.0, 0.0, 0.0, 0.0)
        } else {
            Rect::new(0.0, 0.0, top_h, top_h)
        };

        let (nav_bar, content_viewport) = if kiosk {
            (
                Rect::new(0.0, 0.0, 0.0, 0.0),
                Rect::new(0.0, body_y, w, body_h),
            )
        } else {
            match nav_placement {
                NavPlacement::OverlayDrawer => {
                    // Portrait: NO bottom bar! Full vertical viewport goes to content.
                    let drawer_w = (268.0 * dp).round().min((w * 0.82).round());
                    (
                        Rect::new(0.0, body_y, drawer_w, body_h),
                        Rect::new(0.0, body_y, w, body_h),
                    )
                }
                NavPlacement::DockedSideNav => {
                    let side_w = match viewport {
                        ViewportClass::CompactLandscape => {
                            (208.0 * dp).round().min((w * 0.34).round())
                        }
                        _ => (232.0 * dp).round().min((w * 0.34).round()),
                    };
                    (
                        Rect::new(0.0, body_y, side_w, body_h),
                        Rect::new(side_w, body_y, (w - side_w).max(160.0), body_h),
                    )
                }
            }
        };

        let content_w_dp = content_viewport.w / dp;
        let grid_cols = if content_w_dp >= 760.0 {
            4
        } else if content_w_dp >= 520.0 {
            3
        } else {
            2
        };
        let split_detail = content_w_dp >= 560.0;

        // IBM Carbon UI Shell right-aligned 48dp square utility actions
        let act_w = top_h;
        let top_exit_btn = Rect::new(w - act_w, 0.0, act_w, top_h);
        let top_rotate_btn = Rect::new(w - act_w * 2.0, 0.0, act_w, top_h);
        let top_theme_btn = Rect::new(w - act_w * 3.0, 0.0, act_w, top_h);
        let top_canvas_btn = Rect::new(w - act_w * 4.0, 0.0, act_w, top_h);

        Self {
            width,
            height,
            dp,
            unit,
            viewport,
            nav_placement,
            grid_cols,
            split_detail,
            top_bar,
            trust_bar,
            top_menu_btn,
            nav_bar,
            content_viewport,
            top_canvas_btn,
            top_theme_btn,
            top_rotate_btn,
            top_exit_btn,
        }
    }

    /// Compute vertical SideNav item slots inside `nav_bar`.
    pub fn nav_item_rects(&self, count: usize) -> Vec<Rect> {
        let count = count.max(1);
        let mut out = Vec::with_capacity(count);
        let item_h = (44.0 * self.dp).round();
        let top_pad = self.unit;
        for i in 0..count {
            out.push(Rect::new(
                self.nav_bar.x,
                self.nav_bar.y + top_pad + i as f32 * item_h,
                self.nav_bar.w,
                item_h,
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_four_form_factors() {
        let phone_p = ShellMetrics::compute(1440, 3120, 1.0);
        assert_eq!(phone_p.viewport, ViewportClass::CompactPortrait);
        assert_eq!(phone_p.nav_placement, NavPlacement::OverlayDrawer);
        // Portrait has ZERO bottom bar: content viewport extends to the bottom edge.
        assert_eq!(
            (phone_p.content_viewport.y + phone_p.content_viewport.h).round() as u32,
            3120
        );

        let phone_l = ShellMetrics::compute(3120, 1440, 1.0);
        assert_eq!(phone_l.viewport, ViewportClass::CompactLandscape);
        assert_eq!(phone_l.nav_placement, NavPlacement::DockedSideNav);
        assert!(phone_l.split_detail);

        let foldable = ShellMetrics::compute(2208, 1840, 1.0);
        assert_eq!(foldable.viewport, ViewportClass::MediumFoldable);
        assert_eq!(foldable.nav_placement, NavPlacement::DockedSideNav);

        let tablet = ShellMetrics::compute(2560, 1600, 1.0);
        assert_eq!(tablet.viewport, ViewportClass::ExpandedTablet);
        assert_eq!(tablet.nav_placement, NavPlacement::DockedSideNav);
        assert!(tablet.split_detail);
    }
}
