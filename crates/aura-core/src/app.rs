use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::layout::{Rect, Rotation, ShellMetrics};
use crate::motion::{IbmCurve, KineticScroll, Tween};
use crate::renderer::render_shell;
use crate::schema::WizardManifest;
use crate::telemetry::DeviceTelemetry;
use crate::theme::ThemeId;
use tiny_skia::Pixmap;

/// Primary navigation sections inside the IBM Carbon UI Shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavTab {
    #[default]
    Overview,
    Modules,
    Rescue,
    System,
}

impl NavTab {
    pub const ALL: [NavTab; 4] = [
        NavTab::Overview,
        NavTab::Modules,
        NavTab::Rescue,
        NavTab::System,
    ];

    pub fn index(self) -> usize {
        match self {
            NavTab::Overview => 0,
            NavTab::Modules => 1,
            NavTab::Rescue => 2,
            NavTab::System => 3,
        }
    }

    pub fn from_index(i: usize) -> Self {
        Self::ALL[i % Self::ALL.len()]
    }
}

/// Interactive action bound to a rendered IBM Carbon hit region.
#[derive(Debug, Clone, PartialEq)]
pub enum UiAction {
    SelectTab(NavTab),
    CycleTheme,
    SetTheme(ThemeId),
    CycleRotation,
    SetRotation(Rotation),
    SetScale(f32),
    SetLanguage(Language),
    SelectModule(usize),
    ToggleModule(usize),
    ExitRuntime,
}

/// Side-effect emitted to the platform runtime loop after handling input or a frame tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameOutcome {
    Idle,
    Redraw,
    RotationChanged(Rotation),
    ModuleToggled { id: String, enabled: bool },
    Exit,
}

/// Core IBM Design Language runtime state machine for AURA.
#[derive(Debug, Clone)]
pub struct AuraApp {
    pub manifest: WizardManifest,
    pub telemetry: DeviceTelemetry,
    pub active_tab: NavTab,
    pub selected_module: usize,
    pub theme: ThemeId,
    pub language: Language,
    pub rotation: Rotation,
    pub ui_scale: f32,
    pub metrics: ShellMetrics,
    /// IBM Productive glide for active nav indicator (`0.0..3.0`).
    pub nav_indicator: Tween,
    /// IBM Expressive fade/slide for view transitions (`0.0..1.0`).
    pub view_transition: Tween,
    /// 60–120 Hz kinetic vertical scroll state.
    pub scroll: KineticScroll,
    /// Cached hit-test regions generated directly by the last render pass.
    pub hit_regions: Vec<(Rect, UiAction)>,
    /// Last user status feedback banner inside the shell.
    pub status_banner: Option<String>,
    // Pointer gesture tracking
    touch_down_pos: Option<(i32, i32)>,
    touch_last_pos: Option<(i32, i32)>,
    touch_dragging: bool,
    last_drag_vy: f32,
}

impl AuraApp {
    pub fn new(manifest: WizardManifest, width: u32, height: u32) -> Self {
        let theme = manifest.default_theme;
        Self {
            manifest,
            telemetry: DeviceTelemetry::simulated(),
            active_tab: NavTab::Overview,
            selected_module: 0,
            theme,
            language: Language::En,
            rotation: Rotation::Deg0,
            ui_scale: 1.0,
            metrics: ShellMetrics::compute(width, height, 1.0),
            nav_indicator: Tween::settled(0.0),
            view_transition: Tween::settled(1.0),
            scroll: KineticScroll::default(),
            hit_regions: Vec::new(),
            status_banner: None,
            touch_down_pos: None,
            touch_last_pos: None,
            touch_dragging: false,
            last_drag_vy: 0.0,
        }
    }

    pub fn with_telemetry(mut self, telemetry: DeviceTelemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.metrics = ShellMetrics::compute(width, height, self.ui_scale);
        self.scroll.reset();
    }

    pub fn set_scale(&mut self, scale: f32) {
        self.ui_scale = scale.clamp(0.85, 1.2);
        self.metrics =
            ShellMetrics::compute(self.metrics.width, self.metrics.height, self.ui_scale);
        self.scroll.reset();
    }

    pub fn strings(&self) -> Strings {
        Strings::for_lang(self.language)
    }

    pub fn is_animating(&self) -> bool {
        self.nav_indicator.is_active()
            || self.view_transition.is_active()
            || self.scroll.is_moving()
    }

    /// Advance IBM Productive/Expressive animations and kinetic scroll physics.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.1);
        let a = self.nav_indicator.advance(dt);
        let b = self.view_transition.advance(dt);
        let c = self.scroll.tick(dt);
        a || b || c
    }

    pub fn switch_tab(&mut self, tab: NavTab) {
        if self.active_tab == tab {
            return;
        }
        self.active_tab = tab;
        self.scroll.reset();
        self.nav_indicator
            .start(tab.index() as f32, 0.14, IbmCurve::ProductiveStandard);
        self.view_transition = Tween::settled(0.0);
        self.view_transition
            .start(1.0, 0.24, IbmCurve::ExpressiveEntrance);
    }

    pub fn handle_event(&mut self, event: InputEvent) -> FrameOutcome {
        match event {
            InputEvent::TouchDown { x, y } => {
                self.touch_down_pos = Some((x, y));
                self.touch_last_pos = Some((x, y));
                self.touch_dragging = false;
                self.last_drag_vy = 0.0;
                self.scroll.velocity = 0.0;
                FrameOutcome::Idle
            }
            InputEvent::TouchMove { x, y } => {
                let Some((sx, sy)) = self.touch_down_pos else {
                    return FrameOutcome::Idle;
                };
                let (_lx, ly) = self.touch_last_pos.unwrap_or((sx, sy));
                let total_dist = ((x - sx) as f32).hypot((y - sy) as f32);
                let drag_threshold = (12.0 * self.metrics.dp).max(10.0);
                if total_dist >= drag_threshold {
                    self.touch_dragging = true;
                }
                self.touch_last_pos = Some((x, y));
                if self.touch_dragging
                    && self.metrics.content_viewport.contains(sx as f32, sy as f32)
                {
                    let dy = (y - ly) as f32;
                    self.scroll.drag_by(dy);
                    self.last_drag_vy = dy * 60.0;
                    return FrameOutcome::Redraw;
                }
                FrameOutcome::Idle
            }
            InputEvent::TouchUp { x, y } => {
                let was_drag = self.touch_dragging;
                self.touch_down_pos = None;
                self.touch_last_pos = None;
                self.touch_dragging = false;
                if was_drag {
                    self.scroll.fling(self.last_drag_vy);
                    return FrameOutcome::Redraw;
                }
                self.handle_tap(x as f32, y as f32)
            }
            InputEvent::KeyPress(KeyCode::Back) => {
                if self.active_tab != NavTab::Overview {
                    self.switch_tab(NavTab::Overview);
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::Exit
                }
            }
            InputEvent::KeyPress(KeyCode::VolumeUp) => {
                let next = NavTab::from_index(self.active_tab.index() + 1);
                self.switch_tab(next);
                FrameOutcome::Redraw
            }
            InputEvent::KeyPress(KeyCode::VolumeDown) => {
                self.theme = self.theme.next();
                FrameOutcome::Redraw
            }
            InputEvent::KeyPress(KeyCode::Power) => FrameOutcome::Exit,
            _ => FrameOutcome::Idle,
        }
    }

    fn handle_tap(&mut self, x: f32, y: f32) -> FrameOutcome {
        // Ensure hit regions exist even if handle_tap is called before first render (tests).
        if self.hit_regions.is_empty() {
            let _ = self.render();
        }
        // Check in reverse order so topmost interactive regions win.
        let matched = self
            .hit_regions
            .iter()
            .rev()
            .find(|(rect, _)| rect.contains(x, y))
            .map(|(_, action)| action.clone());

        let Some(action) = matched else {
            return FrameOutcome::Idle;
        };

        match action {
            UiAction::SelectTab(tab) => {
                self.switch_tab(tab);
                FrameOutcome::Redraw
            }
            UiAction::CycleTheme => {
                self.theme = self.theme.next();
                self.status_banner = Some(format!("IBM Carbon theme: {}", self.theme.label()));
                FrameOutcome::Redraw
            }
            UiAction::SetTheme(theme) => {
                self.theme = theme;
                self.status_banner = Some(format!("IBM Carbon theme: {}", theme.label()));
                FrameOutcome::Redraw
            }
            UiAction::CycleRotation => {
                self.rotation = self.rotation.next();
                self.status_banner = Some(format!("Orientation: {}°", self.rotation.degrees()));
                FrameOutcome::RotationChanged(self.rotation)
            }
            UiAction::SetRotation(rot) => {
                self.rotation = rot;
                self.status_banner = Some(format!("Orientation: {}°", rot.degrees()));
                FrameOutcome::RotationChanged(rot)
            }
            UiAction::SetScale(scale) => {
                self.set_scale(scale);
                self.status_banner = Some(format!("Interface scale: {:.0}%", scale * 100.0));
                FrameOutcome::Redraw
            }
            UiAction::SetLanguage(lang) => {
                self.language = lang;
                self.status_banner = Some(format!("Language: {}", lang.label()));
                FrameOutcome::Redraw
            }
            UiAction::SelectModule(idx) => {
                if idx < self.telemetry.modules.len() {
                    self.selected_module = idx;
                }
                FrameOutcome::Redraw
            }
            UiAction::ToggleModule(idx) => {
                if let Some(m) = self.telemetry.modules.get_mut(idx) {
                    m.enabled = !m.enabled;
                    let id = m.id.clone();
                    let enabled = m.enabled;
                    self.status_banner = Some(format!(
                        "{}: {}",
                        m.name,
                        if enabled { "ACTIVE" } else { "DISABLED" }
                    ));
                    return FrameOutcome::ModuleToggled { id, enabled };
                }
                FrameOutcome::Idle
            }
            UiAction::ExitRuntime => FrameOutcome::Exit,
        }
    }

    /// Render the current IBM Carbon UI frame into a `Pixmap` and update exact hit regions.
    pub fn render(&mut self) -> Option<Pixmap> {
        let (pix, hits, max_scroll) = render_shell(self)?;
        self.hit_regions = hits;
        self.scroll.set_bounds(max_scroll);
        Some(pix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_tabs_and_switches_ibm_themes() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        let pix0 = app.render().expect("render overview");
        assert_eq!(pix0.width(), 1440);
        assert_eq!(pix0.height(), 3120);

        // Tap top IBM theme toggle
        let tx = (app.metrics.top_theme_btn.x + 20.0) as i32;
        let ty = (app.metrics.top_theme_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: tx, y: ty }),
            FrameOutcome::Redraw
        );
        assert_eq!(app.theme, ThemeId::Gray90);

        // Switch across all 4 tabs and render cleanly
        for tab in NavTab::ALL {
            app.switch_tab(tab);
            app.tick(0.3);
            assert!(app.render().is_some());
        }
    }
}
