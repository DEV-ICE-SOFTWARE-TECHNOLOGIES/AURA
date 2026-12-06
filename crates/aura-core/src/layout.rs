/// Axis-aligned pixel rectangle for layout & hit-testing.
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

/// Responsive form-factor classification derived from canvas dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    PhonePortrait,
    FoldableSquare,
    TabletOrLandscape,
}

/// Computed layout metrics scaled cleanly to any display resolution (720p..QHD+..4K).
#[derive(Debug, Clone, Copy)]
pub struct UiMetrics {
    pub width: u32,
    pub height: u32,
    pub dp: f32,
    pub device_class: DeviceClass,
    pub status_bar: Rect,
    pub header_bar: Rect,
    pub content_area: Rect,
    pub footer_bar: Rect,
    pub theme_btn: Rect,
    pub lang_btn: Rect,
    pub primary_btn: Rect,
    pub secondary_btn: Rect,
}

impl UiMetrics {
    pub fn compute(width: u32, height: u32) -> Self {
        let w = width.max(320) as f32;
        let h = height.max(320) as f32;
        let short_side = w.min(h);
        let dp = (short_side / 412.0).clamp(0.75, 4.5);

        let aspect = w / h;
        let device_class = if aspect > 1.15 {
            DeviceClass::TabletOrLandscape
        } else if aspect > 0.78 {
            DeviceClass::FoldableSquare
        } else {
            DeviceClass::PhonePortrait
        };

        let status_h = (32.0 * dp).round();
        let header_h = (60.0 * dp).round();
        let footer_h = (84.0 * dp).round();
        let pad = (20.0 * dp).round();

        // Center content column cleanly on wide tablets / landscape displays.
        let max_content_w = match device_class {
            DeviceClass::PhonePortrait => w - pad * 2.0,
            DeviceClass::FoldableSquare => (w - pad * 2.0).min(680.0 * dp),
            DeviceClass::TabletOrLandscape => (w - pad * 2.0).min(820.0 * dp),
        };
        let content_x = ((w - max_content_w) * 0.5).round();

        let status_bar = Rect::new(0.0, 0.0, w, status_h);
        let header_bar = Rect::new(0.0, status_h, w, header_h);
        let content_y = status_h + header_h + pad;
        let content_h = (h - content_y - footer_h - pad).max(120.0);
        let content_area = Rect::new(content_x, content_y, max_content_w, content_h);
        let footer_bar = Rect::new(0.0, h - footer_h, w, footer_h);

        let pill_h = (36.0 * dp).round();
        let pill_y = header_bar.y + ((header_h - pill_h) * 0.5).round();
        let theme_w = (96.0 * dp).round();
        let lang_w = (54.0 * dp).round();
        let gap = (8.0 * dp).round();

        let theme_btn = Rect::new(w - pad - theme_w, pill_y, theme_w, pill_h);
        let lang_btn = Rect::new(theme_btn.x - gap - lang_w, pill_y, lang_w, pill_h);

        let btn_h = (52.0 * dp).round();
        let btn_y = footer_bar.y + ((footer_h - btn_h) * 0.5).round();
        let btn_w = ((max_content_w - gap * 2.0) * 0.46).min(240.0 * dp).round();

        let primary_btn = Rect::new(content_x + max_content_w - btn_w, btn_y, btn_w, btn_h);
        let secondary_btn = Rect::new(content_x, btn_y, btn_w, btn_h);

        Self {
            width,
            height,
            dp,
            device_class,
            status_bar,
            header_bar,
            content_area,
            footer_bar,
            theme_btn,
            lang_btn,
            primary_btn,
            secondary_btn,
        }
    }

    /// Compute card bounding boxes for list/menu/checklist items inside `content_area`.
    pub fn list_item_rects(&self, count: usize, top_offset: f32) -> Vec<Rect> {
        let gap = (12.0 * self.dp).round();
        let item_h = (96.0 * self.dp).round();
        let mut rects = Vec::with_capacity(count);
        for idx in 0..count {
            let y = self.content_area.y + top_offset + (idx as f32) * (item_h + gap);
            rects.push(Rect::new(
                self.content_area.x,
                y,
                self.content_area.w,
                item_h,
            ));
        }
        rects
    }
}
