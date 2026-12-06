use serde::{Deserialize, Serialize};
use tiny_skia::Color;

/// Simple sRGB8 + alpha color token.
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

    pub fn to_skia(self) -> Color {
        Color::from_rgba8(self.r, self.g, self.b, self.a)
    }
}

/// Built-in AROMA 2.0 visual themes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeId {
    #[default]
    CarbonDark,
    CarbonWhite,
    AmoledPure,
    MaterialYou,
    CyberSlate,
    RecoveryClassic,
}

impl ThemeId {
    pub const ALL: [ThemeId; 6] = [
        ThemeId::CarbonDark,
        ThemeId::CarbonWhite,
        ThemeId::AmoledPure,
        ThemeId::MaterialYou,
        ThemeId::CyberSlate,
        ThemeId::RecoveryClassic,
    ];

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeId::CarbonDark => "IBM Carbon Dark",
            ThemeId::CarbonWhite => "IBM Carbon White",
            ThemeId::AmoledPure => "AMOLED Pure",
            ThemeId::MaterialYou => "Material You",
            ThemeId::CyberSlate => "Cyber Slate",
            ThemeId::RecoveryClassic => "Recovery Classic",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "carbon-dark" | "g100" | "dark" => Some(Self::CarbonDark),
            "carbon-white" | "white" | "light" => Some(Self::CarbonWhite),
            "amoled-pure" | "amoled" | "oled" => Some(Self::AmoledPure),
            "material-you" | "material" => Some(Self::MaterialYou),
            "cyber-slate" | "cyber" => Some(Self::CyberSlate),
            "recovery-classic" | "classic" => Some(Self::RecoveryClassic),
            _ => None,
        }
    }

    pub const fn palette(self) -> Palette {
        match self {
            ThemeId::CarbonDark => Palette {
                bg: Rgba::rgb(22, 22, 22),
                surface: Rgba::rgb(38, 38, 38),
                surface_active: Rgba::rgb(53, 53, 53),
                header_bg: Rgba::rgb(18, 18, 18),
                border: Rgba::rgb(64, 64, 64),
                text_primary: Rgba::rgb(244, 244, 244),
                text_secondary: Rgba::rgb(198, 198, 198),
                accent: Rgba::rgb(15, 98, 254),
                accent_text: Rgba::rgb(255, 255, 255),
                success: Rgba::rgb(66, 190, 101),
                warning: Rgba::rgb(241, 194, 27),
                danger: Rgba::rgb(250, 77, 86),
            },
            ThemeId::CarbonWhite => Palette {
                bg: Rgba::rgb(244, 244, 244),
                surface: Rgba::rgb(255, 255, 255),
                surface_active: Rgba::rgb(224, 232, 248),
                header_bg: Rgba::rgb(255, 255, 255),
                border: Rgba::rgb(208, 208, 208),
                text_primary: Rgba::rgb(22, 22, 22),
                text_secondary: Rgba::rgb(82, 82, 82),
                accent: Rgba::rgb(15, 98, 254),
                accent_text: Rgba::rgb(255, 255, 255),
                success: Rgba::rgb(25, 128, 56),
                warning: Rgba::rgb(178, 134, 0),
                danger: Rgba::rgb(218, 30, 40),
            },
            ThemeId::AmoledPure => Palette {
                bg: Rgba::rgb(0, 0, 0),
                surface: Rgba::rgb(18, 18, 22),
                surface_active: Rgba::rgb(28, 34, 48),
                header_bg: Rgba::rgb(0, 0, 0),
                border: Rgba::rgb(44, 48, 58),
                text_primary: Rgba::rgb(250, 250, 255),
                text_secondary: Rgba::rgb(168, 176, 190),
                accent: Rgba::rgb(69, 137, 255),
                accent_text: Rgba::rgb(255, 255, 255),
                success: Rgba::rgb(66, 190, 101),
                warning: Rgba::rgb(241, 194, 27),
                danger: Rgba::rgb(255, 92, 92),
            },
            ThemeId::MaterialYou => Palette {
                bg: Rgba::rgb(20, 18, 24),
                surface: Rgba::rgb(33, 31, 38),
                surface_active: Rgba::rgb(56, 48, 76),
                header_bg: Rgba::rgb(29, 27, 32),
                border: Rgba::rgb(73, 69, 79),
                text_primary: Rgba::rgb(230, 224, 233),
                text_secondary: Rgba::rgb(202, 196, 208),
                accent: Rgba::rgb(208, 188, 255),
                accent_text: Rgba::rgb(56, 30, 114),
                success: Rgba::rgb(129, 212, 149),
                warning: Rgba::rgb(247, 210, 116),
                danger: Rgba::rgb(242, 184, 181),
            },
            ThemeId::CyberSlate => Palette {
                bg: Rgba::rgb(11, 16, 26),
                surface: Rgba::rgb(20, 29, 46),
                surface_active: Rgba::rgb(29, 46, 72),
                header_bg: Rgba::rgb(8, 12, 20),
                border: Rgba::rgb(46, 68, 98),
                text_primary: Rgba::rgb(232, 244, 255),
                text_secondary: Rgba::rgb(148, 176, 208),
                accent: Rgba::rgb(0, 212, 170),
                accent_text: Rgba::rgb(8, 20, 24),
                success: Rgba::rgb(0, 212, 170),
                warning: Rgba::rgb(255, 196, 61),
                danger: Rgba::rgb(255, 86, 120),
            },
            ThemeId::RecoveryClassic => Palette {
                bg: Rgba::rgb(16, 20, 24),
                surface: Rgba::rgb(28, 34, 42),
                surface_active: Rgba::rgb(40, 52, 66),
                header_bg: Rgba::rgb(12, 16, 20),
                border: Rgba::rgb(62, 74, 88),
                text_primary: Rgba::rgb(238, 242, 246),
                text_secondary: Rgba::rgb(164, 176, 190),
                accent: Rgba::rgb(255, 131, 43),
                accent_text: Rgba::rgb(20, 14, 10),
                success: Rgba::rgb(66, 190, 101),
                warning: Rgba::rgb(255, 180, 50),
                danger: Rgba::rgb(240, 72, 72),
            },
        }
    }
}

/// Complete semantic color palette for rendering all UI primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub bg: Rgba,
    pub surface: Rgba,
    pub surface_active: Rgba,
    pub header_bg: Rgba,
    pub border: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub accent: Rgba,
    pub accent_text: Rgba,
    pub success: Rgba,
    pub warning: Rgba,
    pub danger: Rgba,
}
