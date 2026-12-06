use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::layout::{Rect, Rotation, ShellMetrics};
use crate::motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween};
use crate::renderer::render_shell;
use crate::schema::WizardManifest;
use crate::telemetry::DeviceTelemetry;
use crate::theme::{Palette, ThemeId, ibm};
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
    ReplaySplash,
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
    pub theme_from: Palette,
    pub theme_morph: Tween,
    pub language: Language,
    pub rotation: Rotation,
    pub ui_scale: f32,
    pub metrics: ShellMetrics,
    /// Playful IBM 8-Bar + AURA typography launch splashscreen.
    pub splash: SplashState,
    /// IBM Productive glide for active nav indicator (`0.0..3.0`).
    pub nav_indicator: Tween,
    /// IBM Expressive staggered cascade for view transitions (`0.0..1.0`).
    pub view_transition: Tween,
    /// Directional slide sign (`+1.0` moving forward/right, `-1.0` moving backward/left).
    pub tab_direction: f32,
    /// IBM Productive vertical glide for selected module indicator bar.
    pub module_indicator: Tween,
    /// IBM Expressive refresh pulse when changing inspected module.
    pub inspector_transition: Tween,
    /// Animated storage bar fill on Overview arrival.
    pub storage_fill: Tween,
    /// 60–120 Hz kinetic vertical scroll state.
    pub scroll: KineticScroll,
    /// Active playful geometric IBM touch pulses.
    pub pulses: Vec<TouchPulse>,
    /// Currently pressed UI action (for instant tactile `TouchDown` feedback).
    pub pressed_action: Option<UiAction>,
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
            theme_from: theme.palette(),
            theme_morph: Tween::settled(1.0),
            language: Language::En,
            rotation: Rotation::Deg0,
            ui_scale: 1.0,
            metrics: ShellMetrics::compute(width, height, 1.0),
            splash: SplashState::finished(),
            nav_indicator: Tween::settled(0.0),
            view_transition: Tween::settled(1.0),
            tab_direction: 1.0,
            module_indicator: Tween::settled(0.0),
            inspector_transition: Tween::settled(1.0),
            storage_fill: Tween::settled(1.0),
            scroll: KineticScroll::default(),
            pulses: Vec::new(),
            pressed_action: None,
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

    /// Start the playful IBM Splashscreen choreography (used on live hardware startup).
    pub fn start_splash(&mut self) {
        self.splash = SplashState::playing();
        self.view_transition = Tween::settled(0.0);
        self.storage_fill = Tween::settled(0.0);
    }

    /// Current effective palette (smoothly interpolated during IBM theme morphs).
    pub fn active_palette(&self) -> Palette {
        let target = self.theme.palette();
        Palette::lerp(self.theme_from, target, self.theme_morph.value())
    }

    pub fn set_theme_animated(&mut self, next: ThemeId) {
        if self.theme == next {
            return;
        }
        self.theme_from = self.active_palette();
        self.theme = next;
        self.theme_morph
            .restart(0.0, 1.0, 0.24, IbmCurve::ExpressiveStandard);
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.metrics = ShellMetrics::compute(width, height, self.ui_scale);
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.26, IbmCurve::ExpressiveEntrance);
    }

    pub fn set_scale(&mut self, scale: f32) {
        self.ui_scale = scale.clamp(0.85, 1.2);
        self.metrics =
            ShellMetrics::compute(self.metrics.width, self.metrics.height, self.ui_scale);
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.22, IbmCurve::ExpressiveEntrance);
    }

    pub fn strings(&self) -> Strings {
        Strings::for_lang(self.language)
    }

    pub fn is_animating(&self) -> bool {
        self.splash.active
            || self.theme_morph.is_active()
            || self.nav_indicator.is_active()
            || self.view_transition.is_active()
            || self.module_indicator.is_active()
            || self.inspector_transition.is_active()
            || self.storage_fill.is_active()
            || self.scroll.is_moving()
            || !self.pulses.is_empty()
    }

    /// Advance IBM Productive/Expressive animations, splash choreography, pulses, and kinetic scroll.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.08);
        let mut changed = false;

        let (splash_changed, entered_exit) = self.splash.advance(dt);
        changed |= splash_changed;
        if entered_exit {
            // Trigger Overview 2x-Grid staggered cascade right as the splash curtain lifts!
            self.view_transition
                .restart(0.0, 1.0, 0.42, IbmCurve::ExpressiveEntrance);
            self.storage_fill
                .restart(0.0, 1.0, 0.55, IbmCurve::ExpressiveEntrance);
        }

        changed |= self.theme_morph.advance(dt);
        changed |= self.nav_indicator.advance(dt);
        changed |= self.view_transition.advance(dt);
        changed |= self.module_indicator.advance(dt);
        changed |= self.inspector_transition.advance(dt);
        changed |= self.storage_fill.advance(dt);
        changed |= self.scroll.tick(dt);

        if !self.pulses.is_empty() {
            for p in &mut self.pulses {
                p.elapsed += dt;
            }
            self.pulses.retain(TouchPulse::is_alive);
            changed = true;
        }
        changed
    }

    pub fn switch_tab(&mut self, tab: NavTab) {
        if self.active_tab == tab {
            return;
        }
        self.tab_direction = if tab.index() >= self.active_tab.index() {
            1.0
        } else {
            -1.0
        };
        self.active_tab = tab;
        self.scroll.reset();
        self.nav_indicator
            .start(tab.index() as f32, 0.16, IbmCurve::ProductiveStandard);
        self.view_transition
            .restart(0.0, 1.0, 0.34, IbmCurve::ExpressiveEntrance);
        if tab == NavTab::Overview {
            self.storage_fill
                .restart(0.0, 1.0, 0.48, IbmCurve::ExpressiveEntrance);
        }
    }

    fn spawn_pulse(&mut self, x: f32, y: f32) {
        let color = if self.theme.is_dark() {
            ibm::CYAN_40
        } else {
            ibm::BLUE_60
        };
        if self.pulses.len() >= 4 {
            self.pulses.remove(0);
        }
        self.pulses.push(TouchPulse::new(x, y, color));
    }

    fn hit_test(&self, x: f32, y: f32) -> Option<UiAction> {
        self.hit_regions
            .iter()
            .rev()
            .find(|(rect, _)| rect.contains(x, y))
            .map(|(_, action)| action.clone())
    }

    pub fn handle_event(&mut self, event: InputEvent) -> FrameOutcome {
        // Any tap or key during splash skips smoothly into the exit curtain!
        if self.splash.active {
            if matches!(event, InputEvent::TouchUp { .. } | InputEvent::KeyPress(_)) {
                self.splash.skip_to_exit();
                self.view_transition
                    .restart(0.0, 1.0, 0.38, IbmCurve::ExpressiveEntrance);
                self.storage_fill
                    .restart(0.0, 1.0, 0.50, IbmCurve::ExpressiveEntrance);
                return FrameOutcome::Redraw;
            }
            return FrameOutcome::Idle;
        }

        match event {
            InputEvent::TouchDown { x, y } => {
                self.touch_down_pos = Some((x, y));
                self.touch_last_pos = Some((x, y));
                self.touch_dragging = false;
                self.last_drag_vy = 0.0;
                self.scroll.velocity = 0.0;
                self.pressed_action = self.hit_test(x as f32, y as f32);
                if self.pressed_action.is_some() {
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::Idle
                }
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
                    self.pressed_action = None;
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
                let had_press = self.pressed_action.take().is_some();
                self.touch_down_pos = None;
                self.touch_last_pos = None;
                self.touch_dragging = false;
                if was_drag {
                    self.scroll.fling(self.last_drag_vy);
                    return FrameOutcome::Redraw;
                }
                let res = self.handle_tap(x as f32, y as f32);
                if res == FrameOutcome::Idle && had_press {
                    FrameOutcome::Redraw
                } else {
                    res
                }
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
                self.set_theme_animated(self.theme.next());
                FrameOutcome::Redraw
            }
            InputEvent::KeyPress(KeyCode::Power) => FrameOutcome::Exit,
            _ => FrameOutcome::Idle,
        }
    }

    fn handle_tap(&mut self, x: f32, y: f32) -> FrameOutcome {
        if self.hit_regions.is_empty() {
            let _ = self.render();
        }
        let Some(action) = self.hit_test(x, y) else {
            return FrameOutcome::Idle;
        };

        // Playful IBM geometric touch pulse at tap location
        self.spawn_pulse(x, y);

        match action {
            UiAction::SelectTab(tab) => {
                self.switch_tab(tab);
                FrameOutcome::Redraw
            }
            UiAction::CycleTheme => {
                let next = self.theme.next();
                self.set_theme_animated(next);
                self.status_banner = Some(format!("IBM Carbon theme: {}", next.label()));
                FrameOutcome::Redraw
            }
            UiAction::SetTheme(theme) => {
                self.set_theme_animated(theme);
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
                    self.module_indicator
                        .start(idx as f32, 0.14, IbmCurve::ProductiveStandard);
                    self.inspector_transition
                        .restart(0.0, 1.0, 0.22, IbmCurve::ExpressiveEntrance);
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
            UiAction::ReplaySplash => {
                self.active_tab = NavTab::Overview;
                self.nav_indicator = Tween::settled(0.0);
                self.start_splash();
                FrameOutcome::Redraw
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
    fn renders_splash_and_all_tabs_with_ibm_theme_morph() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.start_splash();
        app.tick(0.75);
        assert!(app.splash.active);
        assert!(app.render().is_some());

        // Complete splash into Overview (simulating 50ms frame ticks)
        for _ in 0..45 {
            app.tick(0.05);
        }
        assert!(!app.splash.active);
        let pix0 = app.render().expect("render overview");
        assert_eq!(pix0.width(), 1440);
        assert_eq!(pix0.height(), 3120);

        // Tap top IBM theme toggle -> smooth theme morph starts
        let tx = (app.metrics.top_theme_btn.x + 20.0) as i32;
        let ty = (app.metrics.top_theme_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: tx, y: ty }),
            FrameOutcome::Redraw
        );
        assert_eq!(app.theme, ThemeId::Gray90);
        assert!(app.theme_morph.is_active());
        assert!(!app.pulses.is_empty());

        for tab in NavTab::ALL {
            app.switch_tab(tab);
            app.tick(0.4);
            assert!(app.render().is_some());
        }
    }
}
