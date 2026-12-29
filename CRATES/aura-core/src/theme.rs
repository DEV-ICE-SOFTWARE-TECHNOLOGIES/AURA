use serde::{Deserialize, Serialize};
use tiny_skia::Color;

/// Exact sRGB8 + alpha color token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    pub fn lerp(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        let mix = |a: u8, b: u8| -> u8 {
            (a as f32 + (b as f32 - a as f32) * t)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Self {
            r: mix(self.r, other.r),
            g: mix(self.g, other.g),
            b: mix(self.b, other.b),
            a: mix(self.a, other.a),
        }
    }

    pub fn to_skia(self) -> Color {
        Color::from_rgba8(self.r, self.g, self.b, self.a)
    }
}

/// Official IBM Design Language Color Palette (<https://www.ibm.com/design/language/color>).
pub mod ibm {
    use super::Rgba;

    // Neutral Gray family
    pub const WHITE: Rgba = Rgba::rgb(0xFF, 0xFF, 0xFF);
    pub const GRAY_10: Rgba = Rgba::rgb(0xF4, 0xF4, 0xF4);
    pub const GRAY_20: Rgba = Rgba::rgb(0xE0, 0xE0, 0xE0);
    pub const GRAY_30: Rgba = Rgba::rgb(0xC6, 0xC6, 0xC6);
    pub const GRAY_40: Rgba = Rgba::rgb(0xA8, 0xA8, 0xA8);
    pub const GRAY_50: Rgba = Rgba::rgb(0x8D, 0x8D, 0x8D);
    pub const GRAY_60: Rgba = Rgba::rgb(0x6F, 0x6F, 0x6F);
    pub const GRAY_70: Rgba = Rgba::rgb(0x52, 0x52, 0x52);
    pub const GRAY_80: Rgba = Rgba::rgb(0x39, 0x39, 0x39);
    pub const GRAY_90: Rgba = Rgba::rgb(0x26, 0x26, 0x26);
    pub const GRAY_100: Rgba = Rgba::rgb(0x16, 0x16, 0x16);

    // IBM Blue family
    pub const BLUE_20: Rgba = Rgba::rgb(0xD0, 0xE2, 0xFF);
    pub const BLUE_40: Rgba = Rgba::rgb(0x78, 0xA9, 0xFF);
    pub const BLUE_50: Rgba = Rgba::rgb(0x45, 0x89, 0xFF);
    pub const BLUE_60: Rgba = Rgba::rgb(0x0F, 0x62, 0xFE);
    pub const BLUE_70: Rgba = Rgba::rgb(0x00, 0x43, 0xCE);
    pub const BLUE_80: Rgba = Rgba::rgb(0x00, 0x2D, 0x9C);

    // Support & Data Visualization families (IBM Color Palette)
    pub const CYAN_40: Rgba = Rgba::rgb(0x33, 0xB1, 0xFF);
    pub const TEAL_40: Rgba = Rgba::rgb(0x08, 0xBD, 0xBA);
    pub const TEAL_60: Rgba = Rgba::rgb(0x00, 0x7D, 0x79);
    pub const GREEN_40: Rgba = Rgba::rgb(0x42, 0xBE, 0x65);
    pub const GREEN_60: Rgba = Rgba::rgb(0x19, 0x80, 0x38);
    pub const YELLOW_30: Rgba = Rgba::rgb(0xF1, 0xC2, 0x1B);
    pub const ORANGE_40: Rgba = Rgba::rgb(0xFF, 0x83, 0x2B);
    pub const RED_50: Rgba = Rgba::rgb(0xFA, 0x4D, 0x56);
    pub const RED_60: Rgba = Rgba::rgb(0xDA, 0x1E, 0x28);
    pub const PURPLE_50: Rgba = Rgba::rgb(0xA5, 0x6E, 0xFF);
}

/// The four official IBM Carbon v11 themes — zero non-IBM deviations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeId {
    #[default]
    #[serde(alias = "g100")]
    Gray100,
    #[serde(alias = "g90")]
    Gray90,
    #[serde(alias = "g10")]
    Gray10,
    #[serde(alias = "w")]
    White,
}

impl ThemeId {
    pub const ALL: [ThemeId; 4] = [
        ThemeId::Gray100,
        ThemeId::Gray90,
        ThemeId::Gray10,
        ThemeId::White,
    ];

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeId::Gray100 => "Gray 100",
            ThemeId::Gray90 => "Gray 90",
            ThemeId::Gray10 => "Gray 10",
            ThemeId::White => "White",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            ThemeId::Gray100 => "g100",
            ThemeId::Gray90 => "g90",
            ThemeId::Gray10 => "g10",
            ThemeId::White => "white",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "g100" | "gray100" | "gray-100" | "carbon-dark" | "dark" => Some(Self::Gray100),
            "g90" | "gray90" | "gray-90" => Some(Self::Gray90),
            "g10" | "gray10" | "gray-10" => Some(Self::Gray10),
            "white" | "carbon-white" | "light" => Some(Self::White),
            _ => None,
        }
    }

    pub const fn is_dark(self) -> bool {
        matches!(self, ThemeId::Gray100 | ThemeId::Gray90)
    }

    pub const fn palette(self) -> Palette {
        match self {
            ThemeId::Gray100 => Palette {
                background: ibm::GRAY_100,
                layer_01: ibm::GRAY_90,
                layer_02: ibm::GRAY_80,
                layer_hover: Rgba::rgb(0x33, 0x33, 0x33),
                layer_selected: Rgba::rgb(0x35, 0x35, 0x35),
                shell_header: ibm::GRAY_100,
                shell_border: ibm::GRAY_80,
                border_subtle: ibm::GRAY_80,
                border_strong: ibm::GRAY_60,
                text_primary: ibm::GRAY_10,
                text_secondary: ibm::GRAY_30,
                text_helper: ibm::GRAY_40,
                text_on_color: ibm::WHITE,
                interactive: ibm::BLUE_60,
                interactive_hover: ibm::BLUE_70,
                link_primary: ibm::BLUE_40,
                button_secondary: ibm::GRAY_70,
                button_danger: ibm::RED_60,
                support_success: ibm::GREEN_40,
                support_warning: ibm::YELLOW_30,
                support_error: ibm::RED_50,
                support_info: ibm::BLUE_50,
                tag_blue_bg: ibm::BLUE_80,
                tag_blue_fg: ibm::BLUE_20,
                tag_green_bg: Rgba::rgb(0x0E, 0x60, 0x27),
                tag_green_fg: Rgba::rgb(0xA7, 0xF0, 0xBA),
                tag_gray_bg: ibm::GRAY_80,
                tag_gray_fg: ibm::GRAY_20,
                text_disabled: ibm::GRAY_60,
                surface_disabled: Rgba::rgb(0x20, 0x20, 0x20),
                border_disabled: ibm::GRAY_80,
            },
            ThemeId::Gray90 => Palette {
                background: ibm::GRAY_90,
                layer_01: ibm::GRAY_80,
                layer_02: ibm::GRAY_70,
                layer_hover: Rgba::rgb(0x47, 0x47, 0x47),
                layer_selected: Rgba::rgb(0x4C, 0x4C, 0x4C),
                shell_header: ibm::GRAY_100,
                shell_border: ibm::GRAY_80,
                border_subtle: ibm::GRAY_70,
                border_strong: ibm::GRAY_50,
                text_primary: ibm::GRAY_10,
                text_secondary: ibm::GRAY_30,
                text_helper: ibm::GRAY_40,
                text_on_color: ibm::WHITE,
                interactive: ibm::BLUE_60,
                interactive_hover: ibm::BLUE_70,
                link_primary: ibm::BLUE_40,
                button_secondary: ibm::GRAY_60,
                button_danger: ibm::RED_60,
                support_success: ibm::GREEN_40,
                support_warning: ibm::YELLOW_30,
                support_error: ibm::RED_50,
                support_info: ibm::BLUE_50,
                tag_blue_bg: ibm::BLUE_80,
                tag_blue_fg: ibm::BLUE_20,
                tag_green_bg: Rgba::rgb(0x0E, 0x60, 0x27),
                tag_green_fg: Rgba::rgb(0xA7, 0xF0, 0xBA),
                tag_gray_bg: ibm::GRAY_70,
                tag_gray_fg: ibm::GRAY_10,
                text_disabled: ibm::GRAY_50,
                surface_disabled: Rgba::rgb(0x30, 0x30, 0x30),
                border_disabled: ibm::GRAY_70,
            },
            ThemeId::Gray10 => Palette {
                background: ibm::GRAY_10,
                layer_01: ibm::WHITE,
                layer_02: ibm::GRAY_10,
                layer_hover: Rgba::rgb(0xE8, 0xE8, 0xE8),
                layer_selected: ibm::GRAY_20,
                shell_header: ibm::GRAY_100,
                shell_border: ibm::GRAY_80,
                border_subtle: ibm::GRAY_20,
                border_strong: ibm::GRAY_50,
                text_primary: ibm::GRAY_100,
                text_secondary: ibm::GRAY_70,
                text_helper: ibm::GRAY_60,
                text_on_color: ibm::WHITE,
                interactive: ibm::BLUE_60,
                interactive_hover: ibm::BLUE_70,
                link_primary: ibm::BLUE_60,
                button_secondary: ibm::GRAY_80,
                button_danger: ibm::RED_60,
                support_success: ibm::GREEN_60,
                support_warning: ibm::YELLOW_30,
                support_error: ibm::RED_60,
                support_info: ibm::BLUE_60,
                tag_blue_bg: ibm::BLUE_20,
                tag_blue_fg: ibm::BLUE_80,
                tag_green_bg: Rgba::rgb(0xA7, 0xF0, 0xBA),
                tag_green_fg: Rgba::rgb(0x0E, 0x60, 0x27),
                tag_gray_bg: ibm::GRAY_20,
                tag_gray_fg: ibm::GRAY_100,
                text_disabled: ibm::GRAY_40,
                surface_disabled: Rgba::rgb(0xEE, 0xEE, 0xEE),
                border_disabled: ibm::GRAY_20,
            },
            ThemeId::White => Palette {
                background: ibm::WHITE,
                layer_01: ibm::GRAY_10,
                layer_02: ibm::WHITE,
                layer_hover: Rgba::rgb(0xE8, 0xE8, 0xE8),
                layer_selected: ibm::GRAY_20,
                shell_header: ibm::GRAY_100,
                shell_border: ibm::GRAY_80,
                border_subtle: ibm::GRAY_20,
                border_strong: ibm::GRAY_50,
                text_primary: ibm::GRAY_100,
                text_secondary: ibm::GRAY_70,
                text_helper: ibm::GRAY_60,
                text_on_color: ibm::WHITE,
                interactive: ibm::BLUE_60,
                interactive_hover: ibm::BLUE_70,
                link_primary: ibm::BLUE_60,
                button_secondary: ibm::GRAY_80,
                button_danger: ibm::RED_60,
                support_success: ibm::GREEN_60,
                support_warning: ibm::YELLOW_30,
                support_error: ibm::RED_60,
                support_info: ibm::BLUE_60,
                tag_blue_bg: ibm::BLUE_20,
                tag_blue_fg: ibm::BLUE_80,
                tag_green_bg: Rgba::rgb(0xA7, 0xF0, 0xBA),
                tag_green_fg: Rgba::rgb(0x0E, 0x60, 0x27),
                tag_gray_bg: ibm::GRAY_20,
                tag_gray_fg: ibm::GRAY_100,
                text_disabled: ibm::GRAY_40,
                surface_disabled: Rgba::rgb(0xF4, 0xF4, 0xF4),
                border_disabled: ibm::GRAY_20,
            },
        }
    }
}

/// Official IBM Carbon v11 semantic color token set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub background: Rgba,
    pub layer_01: Rgba,
    pub layer_02: Rgba,
    pub layer_hover: Rgba,
    pub layer_selected: Rgba,
    /// IBM Carbon UI Shell Header stays Gray 100 (`#161616`) across all 4 themes!
    pub shell_header: Rgba,
    pub shell_border: Rgba,
    pub border_subtle: Rgba,
    pub border_strong: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub text_helper: Rgba,
    pub text_on_color: Rgba,
    pub interactive: Rgba,
    pub interactive_hover: Rgba,
    pub link_primary: Rgba,
    pub button_secondary: Rgba,
    pub button_danger: Rgba,
    pub support_success: Rgba,
    pub support_warning: Rgba,
    pub support_error: Rgba,
    pub support_info: Rgba,
    pub tag_blue_bg: Rgba,
    pub tag_blue_fg: Rgba,
    pub tag_green_bg: Rgba,
    pub tag_green_fg: Rgba,
    pub tag_gray_bg: Rgba,
    pub tag_gray_fg: Rgba,
    /// IBM Carbon v11 disabled foreground/text token.
    pub text_disabled: Rgba,
    /// IBM Carbon v11 disabled surface fill token.
    pub surface_disabled: Rgba,
    /// IBM Carbon v11 disabled border token.
    pub border_disabled: Rgba,
}

impl Palette {
    /// Applies a custom accent override (e.g. from DIOS `/metadata/aura/theme.toml`).
    pub fn with_accent(mut self, accent: Rgba) -> Self {
        let darken = |c: u8| -> u8 { ((c as f32) * 0.80).round().clamp(0.0, 255.0) as u8 };
        self.interactive = accent;
        self.interactive_hover = Rgba::rgb(darken(accent.r), darken(accent.g), darken(accent.b));
        self.link_primary = accent;
        self.support_info = accent;
        self
    }

    /// Smoothly interpolate every IBM Carbon semantic token between two palettes.
    pub fn lerp(from: Self, to: Self, t: f32) -> Self {
        if t <= 0.0 {
            return from;
        }
        if t >= 1.0 {
            return to;
        }
        Self {
            background: from.background.lerp(to.background, t),
            layer_01: from.layer_01.lerp(to.layer_01, t),
            layer_02: from.layer_02.lerp(to.layer_02, t),
            layer_hover: from.layer_hover.lerp(to.layer_hover, t),
            layer_selected: from.layer_selected.lerp(to.layer_selected, t),
            shell_header: from.shell_header.lerp(to.shell_header, t),
            shell_border: from.shell_border.lerp(to.shell_border, t),
            border_subtle: from.border_subtle.lerp(to.border_subtle, t),
            border_strong: from.border_strong.lerp(to.border_strong, t),
            text_primary: from.text_primary.lerp(to.text_primary, t),
            text_secondary: from.text_secondary.lerp(to.text_secondary, t),
            text_helper: from.text_helper.lerp(to.text_helper, t),
            text_on_color: from.text_on_color.lerp(to.text_on_color, t),
            interactive: from.interactive.lerp(to.interactive, t),
            interactive_hover: from.interactive_hover.lerp(to.interactive_hover, t),
            link_primary: from.link_primary.lerp(to.link_primary, t),
            button_secondary: from.button_secondary.lerp(to.button_secondary, t),
            button_danger: from.button_danger.lerp(to.button_danger, t),
            support_success: from.support_success.lerp(to.support_success, t),
            support_warning: from.support_warning.lerp(to.support_warning, t),
            support_error: from.support_error.lerp(to.support_error, t),
            support_info: from.support_info.lerp(to.support_info, t),
            tag_blue_bg: from.tag_blue_bg.lerp(to.tag_blue_bg, t),
            tag_blue_fg: from.tag_blue_fg.lerp(to.tag_blue_fg, t),
            tag_green_bg: from.tag_green_bg.lerp(to.tag_green_bg, t),
            tag_green_fg: from.tag_green_fg.lerp(to.tag_green_fg, t),
            tag_gray_bg: from.tag_gray_bg.lerp(to.tag_gray_bg, t),
            tag_gray_fg: from.tag_gray_fg.lerp(to.tag_gray_fg, t),
            text_disabled: from.text_disabled.lerp(to.text_disabled, t),
            surface_disabled: from.surface_disabled.lerp(to.surface_disabled, t),
            border_disabled: from.border_disabled.lerp(to.border_disabled, t),
        }
    }
}
