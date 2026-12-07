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
    /// Phones in portrait (e.g. Pixel 7 Pro 1440x3120) -> Bottom Carbon Nav Bar.
    CompactPortrait,
    /// Phones rotated to landscape (e.g. 3120x1440) -> Compact Left Icon Rail + 2-col Grid.
    CompactLandscape,
    /// Unfolded foldables / small tablets (e.g. 2208x1840) -> Left Icon Rail + 2-col Grid.
    MediumFoldable,
    /// Large tablets / desktop (e.g. 2560x1600) -> Expanded 224dp Carbon Side Nav + Master-Detail.
    ExpandedTablet,
}

/// Placement of primary shell navigation derived from [`ViewportClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPlacement {
    BottomBar,
    LeftCompactRail,
    LeftExpandedSideNav,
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
    pub nav_bar: Rect,
    pub content_viewport: Rect,
    pub top_canvas_btn: Rect,
    pub top_theme_btn: Rect,
    pub top_rotate_btn: Rect,
    pub top_exit_btn: Rect,
}

impl ShellMetrics {
    pub fn compute(width: u32, height: u32, user_scale: f32) -> Self {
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
            ViewportClass::CompactPortrait => NavPlacement::BottomBar,
            ViewportClass::CompactLandscape | ViewportClass::MediumFoldable => {
                NavPlacement::LeftCompactRail
            }
            ViewportClass::ExpandedTablet => NavPlacement::LeftExpandedSideNav,
        };

        let top_h = match viewport {
            ViewportClass::CompactLandscape => (44.0 * dp).round(),
            _ => (48.0 * dp).round(),
        };
        let top_bar = Rect::new(0.0, 0.0, w, top_h);

        let (nav_bar, content_viewport) = match nav_placement {
            NavPlacement::BottomBar => {
                let nav_h = (60.0 * dp).round();
                (
                    Rect::new(0.0, h - nav_h, w, nav_h),
                    Rect::new(0.0, top_h, w, (h - top_h - nav_h).max(100.0)),
                )
            }
            NavPlacement::LeftCompactRail => {
                let rail_w = (72.0 * dp).round();
                (
                    Rect::new(0.0, top_h, rail_w, (h - top_h).max(100.0)),
                    Rect::new(
                        rail_w,
                        top_h,
                        (w - rail_w).max(160.0),
                        (h - top_h).max(100.0),
                    ),
                )
            }
            NavPlacement::LeftExpandedSideNav => {
                let rail_w = (224.0 * dp).round();
                (
                    Rect::new(0.0, top_h, rail_w, (h - top_h).max(100.0)),
                    Rect::new(
                        rail_w,
                        top_h,
                        (w - rail_w).max(200.0),
                        (h - top_h).max(100.0),
                    ),
                )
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
            nav_bar,
            content_viewport,
            top_canvas_btn,
            top_theme_btn,
            top_rotate_btn,
            top_exit_btn,
        }
    }

    /// Compute the 4 navigation item slots inside `nav_bar`.
    pub fn nav_item_rects(&self, count: usize) -> Vec<Rect> {
        let count = count.max(1);
        let mut out = Vec::with_capacity(count);
        match self.nav_placement {
            NavPlacement::BottomBar => {
                let item_w = self.nav_bar.w / count as f32;
                for i in 0..count {
                    out.push(Rect::new(
                        self.nav_bar.x + i as f32 * item_w,
                        self.nav_bar.y,
                        item_w,
                        self.nav_bar.h,
                    ));
                }
            }
            NavPlacement::LeftCompactRail => {
                let item_h = (60.0 * self.dp).round();
                for i in 0..count {
                    out.push(Rect::new(
                        self.nav_bar.x,
                        self.nav_bar.y + i as f32 * item_h,
                        self.nav_bar.w,
                        item_h,
                    ));
                }
            }
            NavPlacement::LeftExpandedSideNav => {
                let item_h = (48.0 * self.dp).round();
                let top_pad = self.unit * 2.0;
                for i in 0..count {
                    out.push(Rect::new(
                        self.nav_bar.x,
                        self.nav_bar.y + top_pad + i as f32 * item_h,
                        self.nav_bar.w,
                        item_h,
                    ));
                }
            }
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
        assert_eq!(phone_p.nav_placement, NavPlacement::BottomBar);

        let phone_l = ShellMetrics::compute(3120, 1440, 1.0);
        assert_eq!(phone_l.viewport, ViewportClass::CompactLandscape);
        assert_eq!(phone_l.nav_placement, NavPlacement::LeftCompactRail);
        assert!(phone_l.split_detail);

        let foldable = ShellMetrics::compute(2208, 1840, 1.0);
        assert_eq!(foldable.viewport, ViewportClass::MediumFoldable);
        assert_eq!(foldable.nav_placement, NavPlacement::LeftCompactRail);

        let tablet = ShellMetrics::compute(2560, 1600, 1.0);
        assert_eq!(tablet.viewport, ViewportClass::ExpandedTablet);
        assert_eq!(tablet.nav_placement, NavPlacement::LeftExpandedSideNav);
        assert!(tablet.split_detail);
    }
}
