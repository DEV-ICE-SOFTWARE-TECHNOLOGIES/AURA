use crate::audio::{AudioSettings, SoundCategory, SoundCue};
use crate::display_list::DisplayList;
use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::kinetic_bg::KineticCanvas;
use crate::layout::{Rect, Rotation, ShellMetrics};
use crate::motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween};
use crate::renderer::render_shell_to_display_list;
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
    SetKineticBg(bool),
    ToggleShowcase,
    NextKineticChapter,
    SetScreensaverEnabled(bool),
    SetScreensaverTimeout(f32),
    PreviewScreensaver,
    ToggleSoundCategory(SoundCategory),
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
    VolumeChanged(u32),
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
    /// Endless procedural IBM Design Philosophy kinetic background engine.
    pub kinetic: KineticCanvas,
    /// Automatic playful IBM Kinetic Screensaver settings (default: ON, 30s timeout).
    pub screensaver_enabled: bool,
    pub screensaver_timeout_sec: f32,
    pub idle_seconds: f32,
    pub screensaver_active: bool,
    /// Playful UI parting choreography (`0.0` = UI assembled, `1.0` = UI parted off-screen).
    pub screensaver_choreo: Tween,
    /// Granular Android-style IBM Sonic Brand audio toggles.
    pub audio: AudioSettings,
    /// Dynamic hardware volume steps (e.g. 100 with system.prop module, 15/25 stock, works in Android & Recovery).
    pub volume_current: u32,
    pub volume_max: u32,
    pub volume_hud_timer: f32,
    pub volume_hud_anim: Tween,
    volume_tick_cooldown: f32,
    /// Queued sound cues for the platform audio backend to play asynchronously.
    pending_sounds: Vec<SoundCue>,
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
    /// Reusable compact binary GPU DisplayList (zero allocations per frame).
    frame_list: DisplayList,
    /// Reusable CPU framebuffer (eliminates 18 MB per-frame heap allocations in software mode).
    cached_pixmap: Option<Pixmap>,
    // Pointer gesture tracking
    touch_down_pos: Option<(i32, i32)>,
    touch_last_pos: Option<(i32, i32)>,
    touch_dragging: bool,
    last_drag_vy: f32,
    /// True if TouchDown just woke the auto-screensaver (suppresses accidental click on TouchUp).
    woke_from_screensaver: bool,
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
            kinetic: KineticCanvas::default(),
            screensaver_enabled: true,
            screensaver_timeout_sec: 30.0,
            idle_seconds: 0.0,
            screensaver_active: false,
            screensaver_choreo: Tween::settled(0.0),
            audio: AudioSettings::default(),
            volume_current: 10,
            volume_max: 15,
            volume_hud_timer: 0.0,
            volume_hud_anim: Tween::settled(0.0),
            volume_tick_cooldown: 0.0,
            pending_sounds: Vec::new(),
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
            frame_list: DisplayList::new(width, height),
            cached_pixmap: None,
            touch_down_pos: None,
            touch_last_pos: None,
            touch_dragging: false,
            last_drag_vy: 0.0,
            woke_from_screensaver: false,
        }
    }

    pub fn with_telemetry(mut self, telemetry: DeviceTelemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Configure detected hardware volume range (`max` from Android `IAudioService` or Recovery `ro.config.media_vol_steps`).
    pub fn set_volume_state(&mut self, current: u32, max: u32) {
        let m = max.clamp(1, 200);
        self.volume_max = m;
        self.volume_current = current.min(m);
    }

    /// Step volume by `delta` (`+1` / `-1`), trigger the IBM Carbon Volume HUD, and return the new index.
    pub fn adjust_volume(&mut self, delta: i32) -> u32 {
        let next = (self.volume_current as i32 + delta).clamp(0, self.volume_max as i32) as u32;
        self.volume_current = next;
        let was_hidden = self.volume_hud_timer <= 0.0;
        self.volume_hud_timer = 1.85;
        if was_hidden {
            self.volume_hud_anim
                .start(1.0, 0.16, IbmCurve::ExpressiveEntrance);
        }
        if next > 0 && self.volume_tick_cooldown <= 0.0 {
            self.emit_sound(SoundCue::VolumeTick);
            self.volume_tick_cooldown = 0.075;
        }
        next
    }

    /// Queue an IBM Sonic Brand sound cue if permitted by the user's granular audio toggles.
    pub fn emit_sound(&mut self, cue: SoundCue) {
        if self.audio.is_allowed(cue) && self.pending_sounds.len() < 8 {
            self.pending_sounds.push(cue);
        }
    }

    /// Drain all queued sound cues for asynchronous playback by the platform backend.
    pub fn take_pending_sounds(&mut self) -> Vec<SoundCue> {
        std::mem::take(&mut self.pending_sounds)
    }

    /// Start the playful IBM Splashscreen choreography (used on live hardware startup).
    pub fn start_splash(&mut self) {
        self.kinetic.showcase_fullscreen = false;
        self.screensaver_active = false;
        self.screensaver_choreo = Tween::settled(0.0);
        self.idle_seconds = 0.0;
        self.splash = SplashState::playing();
        self.view_transition = Tween::settled(0.0);
        self.storage_fill = Tween::settled(0.0);
        self.emit_sound(SoundCue::SplashMnemonic);
    }

    /// Playfully part the UI off-screen and bring the IBM Kinetic Canvas to the foreground.
    pub fn enter_screensaver(&mut self) {
        if self.screensaver_active || self.kinetic.showcase_fullscreen {
            return;
        }
        self.screensaver_active = true;
        self.pressed_action = None;
        self.screensaver_choreo
            .start(1.0, 0.58, IbmCurve::ExpressiveStandard);
        self.emit_sound(SoundCue::ScreensaverEnter);
    }

    /// Playfully reassemble the UI from the edges when waking from the Screensaver.
    pub fn wake_from_screensaver(&mut self, impulse_xy: Option<(f32, f32)>) {
        if !self.screensaver_active {
            return;
        }
        self.screensaver_active = false;
        self.idle_seconds = 0.0;
        self.screensaver_choreo
            .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
        if let Some((x, y)) = impulse_xy {
            self.kinetic.spawn_impulse(x, y);
            self.spawn_pulse(x, y);
        }
        self.emit_sound(SoundCue::ScreensaverWake);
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
        self.emit_sound(SoundCue::ThemeMorph);
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.metrics = ShellMetrics::compute(width, height, self.ui_scale);
        self.scroll.reset();
        self.cached_pixmap = None;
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
            || self.kinetic.enabled
            || self.kinetic.showcase_fullscreen
            || self.screensaver_active
            || self.screensaver_choreo.is_active()
            || self.volume_hud_timer > 0.0
            || self.volume_hud_anim.is_active()
            || self.theme_morph.is_active()
            || self.nav_indicator.is_active()
            || self.view_transition.is_active()
            || self.module_indicator.is_active()
            || self.inspector_transition.is_active()
            || self.storage_fill.is_active()
            || self.scroll.is_moving()
            || !self.pulses.is_empty()
    }

    /// Advance IBM animations, idle screensaver timer, kinetic canvas, splash, pulses, and scroll.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.08);
        let mut changed = false;

        // Track idle time for automatic playful IBM Kinetic Screensaver
        if self.screensaver_enabled
            && !self.splash.active
            && !self.screensaver_active
            && !self.kinetic.showcase_fullscreen
        {
            self.idle_seconds += dt;
            if self.idle_seconds >= self.screensaver_timeout_sec {
                self.enter_screensaver();
                changed = true;
            }
        }

        changed |= self.screensaver_choreo.advance(dt);
        changed |= self.kinetic.tick(dt, self.screensaver_choreo.value());

        if self.volume_tick_cooldown > 0.0 {
            self.volume_tick_cooldown = (self.volume_tick_cooldown - dt).max(0.0);
        }
        if self.volume_hud_timer > 0.0 {
            self.volume_hud_timer = (self.volume_hud_timer - dt).max(0.0);
            if self.volume_hud_timer == 0.0 {
                self.volume_hud_anim
                    .start(0.0, 0.22, IbmCurve::ProductiveStandard);
            }
            changed = true;
        }
        changed |= self.volume_hud_anim.advance(dt);

        let (splash_changed, entered_exit) = self.splash.advance(dt);
        changed |= splash_changed;
        if entered_exit {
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
        let forward = tab.index() >= self.active_tab.index();
        self.tab_direction = if forward { 1.0 } else { -1.0 };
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
        self.emit_sound(if forward {
            SoundCue::NavForward
        } else {
            SoundCue::NavBack
        });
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
        self.idle_seconds = 0.0;

        // Volume keys ALWAYS adjust real hardware volume (never hijack navigation or wake screensaver!)
        match event {
            InputEvent::KeyPress(KeyCode::VolumeUp) => {
                let next = self.adjust_volume(1);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyPress(KeyCode::VolumeDown) => {
                let next = self.adjust_volume(-1);
                return FrameOutcome::VolumeChanged(next);
            }
            _ => {}
        }

        // Any tap or key during splash skips smoothly into the exit curtain!
        if self.splash.active {
            if matches!(event, InputEvent::TouchUp { .. } | InputEvent::KeyPress(_)) {
                self.splash.skip_to_exit();
                self.view_transition
                    .restart(0.0, 1.0, 0.38, IbmCurve::ExpressiveEntrance);
                self.storage_fill
                    .restart(0.0, 1.0, 0.50, IbmCurve::ExpressiveEntrance);
                self.emit_sound(SoundCue::TouchPluck);
                return FrameOutcome::Redraw;
            }
            return FrameOutcome::Idle;
        }

        // Auto-Screensaver: ANY touch or key immediately wakes with a playful orbital ripple & UI reassembly!
        if self.screensaver_active {
            match event {
                InputEvent::TouchDown { x, y } => {
                    self.woke_from_screensaver = true;
                    self.wake_from_screensaver(Some((x as f32, y as f32)));
                    return FrameOutcome::Redraw;
                }
                InputEvent::TouchUp { x, y } => {
                    // Remote FIFO single-shot tap sends TouchDown+TouchUp or TouchUp directly
                    if !self.woke_from_screensaver {
                        self.wake_from_screensaver(Some((x as f32, y as f32)));
                    }
                    self.woke_from_screensaver = false;
                    return FrameOutcome::Redraw;
                }
                InputEvent::KeyPress(KeyCode::Power) => return FrameOutcome::Exit,
                InputEvent::KeyPress(_) => {
                    self.wake_from_screensaver(None);
                    return FrameOutcome::Redraw;
                }
                _ => return FrameOutcome::Idle,
            }
        }

        match event {
            InputEvent::TouchDown { x, y } => {
                self.woke_from_screensaver = false;
                self.touch_down_pos = Some((x, y));
                self.touch_last_pos = Some((x, y));
                self.touch_dragging = false;
                self.last_drag_vy = 0.0;
                self.scroll.velocity = 0.0;
                self.pressed_action = self.hit_test(x as f32, y as f32);
                if self.kinetic.showcase_fullscreen && self.pressed_action.is_none() {
                    self.kinetic.spawn_impulse(x as f32, y as f32);
                    self.emit_sound(SoundCue::RipplePing);
                    return FrameOutcome::Redraw;
                }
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
                if self.kinetic.showcase_fullscreen {
                    let (lx, ly) = self.touch_last_pos.unwrap_or((sx, sy));
                    if ((x - lx) as f32).hypot((y - ly) as f32) > 48.0 * self.metrics.dp {
                        self.kinetic.spawn_impulse(x as f32, y as f32);
                        self.touch_last_pos = Some((x, y));
                        return FrameOutcome::Redraw;
                    }
                    return FrameOutcome::Idle;
                }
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
                if self.woke_from_screensaver {
                    self.woke_from_screensaver = false;
                    return FrameOutcome::Idle;
                }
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
                if self.kinetic.showcase_fullscreen {
                    self.kinetic.showcase_fullscreen = false;
                    self.screensaver_choreo
                        .start(0.0, 0.54, IbmCurve::ExpressiveEntrance);
                    self.emit_sound(SoundCue::ScreensaverWake);
                    FrameOutcome::Redraw
                } else if self.active_tab != NavTab::Overview {
                    self.switch_tab(NavTab::Overview);
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::Exit
                }
            }
            InputEvent::KeyPress(KeyCode::Power) => FrameOutcome::Exit,
            _ => FrameOutcome::Idle,
        }
    }

    fn handle_tap(&mut self, x: f32, y: f32) -> FrameOutcome {
        if self.hit_regions.is_empty() {
            let _ = self.render_display_list();
        }
        let Some(action) = self.hit_test(x, y) else {
            if self.kinetic.enabled || self.kinetic.showcase_fullscreen {
                self.kinetic.spawn_impulse(x, y);
                self.emit_sound(if self.kinetic.showcase_fullscreen {
                    SoundCue::RipplePing
                } else {
                    SoundCue::TouchPluck
                });
                return FrameOutcome::Redraw;
            }
            return FrameOutcome::Idle;
        };

        // Playful IBM geometric touch pulse + subtle background orbital ripple
        self.spawn_pulse(x, y);
        if self.kinetic.enabled {
            self.kinetic.spawn_impulse(x, y);
        }

        match action {
            UiAction::SelectTab(tab) => {
                if self.active_tab == tab {
                    self.emit_sound(SoundCue::TouchPluck);
                } else {
                    self.switch_tab(tab);
                }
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
                self.emit_sound(SoundCue::NavForward);
                self.status_banner = Some(format!("Orientation: {}°", self.rotation.degrees()));
                FrameOutcome::RotationChanged(self.rotation)
            }
            UiAction::SetRotation(rot) => {
                self.rotation = rot;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!("Orientation: {}°", rot.degrees()));
                FrameOutcome::RotationChanged(rot)
            }
            UiAction::SetScale(scale) => {
                self.set_scale(scale);
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!("Interface scale: {:.0}%", scale * 100.0));
                FrameOutcome::Redraw
            }
            UiAction::SetLanguage(lang) => {
                self.language = lang;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!("Language: {}", lang.label()));
                FrameOutcome::Redraw
            }
            UiAction::SetKineticBg(enabled) => {
                self.kinetic.enabled = enabled;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "IBM Kinetic Canvas: {}",
                    if enabled {
                        "Dynamic 120Hz"
                    } else {
                        "Static Carbon"
                    }
                ));
                FrameOutcome::Redraw
            }
            UiAction::ToggleShowcase => {
                self.kinetic.showcase_fullscreen = !self.kinetic.showcase_fullscreen;
                if self.kinetic.showcase_fullscreen {
                    self.screensaver_choreo
                        .start(1.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverEnter);
                } else {
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                }
                FrameOutcome::Redraw
            }
            UiAction::NextKineticChapter => {
                self.kinetic.next_chapter();
                self.emit_sound(SoundCue::NavForward);
                FrameOutcome::Redraw
            }
            UiAction::SetScreensaverEnabled(enabled) => {
                self.screensaver_enabled = enabled;
                self.idle_seconds = 0.0;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "IBM Screensaver: {}",
                    if enabled { "ON" } else { "OFF" }
                ));
                FrameOutcome::Redraw
            }
            UiAction::SetScreensaverTimeout(secs) => {
                self.screensaver_timeout_sec = secs.clamp(5.0, 600.0);
                self.idle_seconds = 0.0;
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some(format!(
                    "Screensaver timeout: {:.0}s",
                    self.screensaver_timeout_sec
                ));
                FrameOutcome::Redraw
            }
            UiAction::PreviewScreensaver => {
                self.enter_screensaver();
                FrameOutcome::Redraw
            }
            UiAction::ToggleSoundCategory(cat) => {
                let now_on = self.audio.toggle_category(cat);
                if now_on {
                    let preview = match cat {
                        SoundCategory::Master => SoundCue::ActionConfirm,
                        SoundCategory::Splash => SoundCue::SplashMnemonic,
                        SoundCategory::Touch => SoundCue::TouchPluck,
                        SoundCategory::Transitions => SoundCue::NavForward,
                        SoundCategory::Screensaver => SoundCue::ScreensaverWake,
                    };
                    self.emit_sound(preview);
                }
                FrameOutcome::Redraw
            }
            UiAction::SelectModule(idx) => {
                if idx < self.telemetry.modules.len() {
                    self.selected_module = idx;
                    self.module_indicator
                        .start(idx as f32, 0.14, IbmCurve::ProductiveStandard);
                    self.inspector_transition
                        .restart(0.0, 1.0, 0.22, IbmCurve::ExpressiveEntrance);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::ToggleModule(idx) => {
                if let Some(m) = self.telemetry.modules.get_mut(idx) {
                    m.enabled = !m.enabled;
                    let id = m.id.clone();
                    let name = m.name.clone();
                    let enabled = m.enabled;
                    self.emit_sound(SoundCue::ActionConfirm);
                    self.status_banner = Some(format!(
                        "{}: {}",
                        name,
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

    /// Build the compact binary GPU `DisplayList` (~1-10 KB/frame) and update exact hit regions.
    pub fn render_display_list(&mut self) -> &DisplayList {
        let mut dl = std::mem::take(&mut self.frame_list);
        let (hits, max_scroll) = render_shell_to_display_list(self, &mut dl);
        self.hit_regions = hits;
        self.scroll.set_bounds(max_scroll);
        self.frame_list = dl;
        &self.frame_list
    }

    /// Render via the Turbo-CPU software rasterizer into a reused internal `Pixmap`
    /// (zero 18 MB per-frame reallocations for Recovery / Headless / WASM).
    pub fn render_into_cached(&mut self) -> Option<&Pixmap> {
        let w = self.metrics.width;
        let h = self.metrics.height;
        let _ = self.render_display_list();
        let needs_alloc = self
            .cached_pixmap
            .as_ref()
            .is_none_or(|p| p.width() != w || p.height() != h);
        if needs_alloc {
            self.cached_pixmap = Pixmap::new(w, h);
        }
        let pix = self.cached_pixmap.as_mut()?;
        self.frame_list.rasterize_into(pix);
        self.cached_pixmap.as_ref()
    }

    /// Render a standalone owned `Pixmap` (used by `aura render` CLI & tests).
    pub fn render(&mut self) -> Option<Pixmap> {
        let _ = self.render_display_list();
        let mut pix = Pixmap::new(self.metrics.width, self.metrics.height)?;
        self.frame_list.rasterize_into(&mut pix);
        Some(pix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_splash_showcase_screensaver_and_audio_cues() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        assert!(app.screensaver_enabled);
        assert!((app.screensaver_timeout_sec - 30.0).abs() < 0.01);

        app.start_splash();
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::SplashMnemonic)
        );
        app.tick(0.75);
        assert!(app.splash.active);
        assert!(!app.render_display_list().is_empty());

        // Complete splash into Overview
        for _ in 0..45 {
            app.tick(0.05);
        }
        assert!(!app.splash.active);
        let pix0 = app.render().expect("render overview");
        assert_eq!(pix0.width(), 1440);
        assert_eq!(pix0.height(), 3120);

        // Idle for 30s -> automatic playful IBM Screensaver triggers with sound!
        app.idle_seconds = 29.96;
        app.tick(0.05);
        assert!(app.screensaver_active);
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::ScreensaverEnter)
        );

        // Mid-choreography parting frame renders cleanly
        app.tick(0.30);
        assert!(app.render_into_cached().is_some());

        // Touch wakes screensaver cleanly with wake sound & consumes tap
        assert_eq!(
            app.handle_event(InputEvent::TouchDown { x: 700, y: 1400 }),
            FrameOutcome::Redraw
        );
        assert!(!app.screensaver_active);
        assert!(
            app.take_pending_sounds()
                .contains(&SoundCue::ScreensaverWake)
        );
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: 700, y: 1400 }),
            FrameOutcome::Idle
        );

        // Tap top IBM theme toggle -> smooth theme morph + ThemeMorph sound
        let tx = (app.metrics.top_theme_btn.x + 20.0) as i32;
        let ty = (app.metrics.top_theme_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: tx, y: ty }),
            FrameOutcome::Redraw
        );
        assert_eq!(app.theme, ThemeId::Gray90);
        assert!(app.take_pending_sounds().contains(&SoundCue::ThemeMorph));

        // All tabs render cleanly
        for tab in NavTab::ALL {
            app.switch_tab(tab);
            app.tick(0.4);
            assert!(app.render_into_cached().is_some());
        }
    }
}
