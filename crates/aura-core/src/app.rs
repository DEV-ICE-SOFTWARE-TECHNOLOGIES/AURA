use crate::audio::{AudioSettings, SoundCategory, SoundCue};
use crate::display_list::DisplayList;
use crate::haptics::{HapticCategory, HapticCue, HapticPulse, HapticSettings, HapticStrength};
use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::installer::{InstallerSession, InstallerStep};
use crate::kinetic_bg::KineticCanvas;
use crate::layout::{Rect, Rotation, ShellMetrics};
use crate::motion::{IbmCurve, KineticScroll, SplashState, TouchPulse, Tween};
use crate::registry::{HubProject, default_hub_projects};
use crate::renderer::render_shell_to_display_list;
use crate::schema::{PackageKind, WizardManifest};
use crate::settings::{
    ExecutionContext, RebootRequirement, RuntimeControlState, SettingApplyResult, SettingControl,
    SettingSchema, SettingValue,
};
use crate::telemetry::DeviceTelemetry;
use crate::theme::{Palette, ThemeId, ibm};
use tiny_skia::Pixmap;

/// Primary navigation sections inside the IBM Carbon UI Shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavTab {
    #[default]
    Overview,
    Root,
    Modules,
    Rescue,
    System,
}

impl NavTab {
    pub const ALL: [NavTab; 5] = [
        NavTab::Overview,
        NavTab::Root,
        NavTab::Modules,
        NavTab::Rescue,
        NavTab::System,
    ];

    pub fn index(self) -> usize {
        match self {
            NavTab::Overview => 0,
            NavTab::Root => 1,
            NavTab::Modules => 2,
            NavTab::Rescue => 3,
            NavTab::System => 4,
        }
    }

    pub fn from_index(i: usize) -> Self {
        Self::ALL[i % Self::ALL.len()]
    }
}

/// Interactive action bound to a rendered IBM Carbon hit region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerSection {
    LocalPackages,
    OnlineHub,
    Templates,
}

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
    ToggleHapticCategory(HapticCategory),
    SetHapticStrength(HapticStrength),
    SelectModule(usize),
    ToggleModule(usize),
    OpenTemplate(PackageKind),
    OpenZipPackage(usize),
    ToggleInstallerSection(InstallerSection),
    RefreshOnlineHub,
    InstallHubProject(usize),
    InstallerClose,
    InstallerNext,
    InstallerBack,
    InstallerToggleDryRun,
    InstallerToggleOption(usize),
    InstallerStart,
    ApplySetting {
        key: String,
        value: SettingValue,
    },
    ToggleAppListExpanded(String),
    RequestConfirmSettingAction {
        key: String,
        title: String,
        prompt: String,
    },
    CancelConfirmSettingAction,
    ConfirmSettingAction,
    ToggleWebUi,
    RotateWebUiToken,
    ReplaySplash,
    RequestExit,
    CancelExit,
    ConfirmExit,
    CancelSuManagerTakeover,
    ConfirmSuManagerTakeover,
}

/// Side-effect emitted to the platform runtime loop after handling input or a frame tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameOutcome {
    Idle,
    Redraw,
    RotationChanged(Rotation),
    ModuleToggled {
        id: String,
        enabled: bool,
    },
    VolumeChanged(u32),
    OpenZipPackage(String),
    RefreshOnlineHub,
    DownloadHubProject(HubProject),
    ExecuteLiveInstall {
        zip_path: String,
        manifest: Box<WizardManifest>,
        props: Vec<String>,
        dirs: Vec<String>,
    },
    ApplyRootSetting {
        key: String,
        value: SettingValue,
    },
    RestoreSnapshot {
        snapshot_id: String,
    },
    WebUiControl {
        action: String,
        port: Option<u16>,
    },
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
    /// Granular IBM Tactile Haptics settings (vibration strength & categories).
    pub haptics: HapticSettings,
    /// Dynamic hardware volume steps (e.g. 100 with system.prop module, 15/25 stock, works in Android & Recovery).
    pub volume_current: u32,
    pub volume_max: u32,
    pub volume_hud_timer: f32,
    pub volume_hud_anim: Tween,
    volume_tick_cooldown: f32,
    /// Queued sound cues for the platform audio backend to play asynchronously.
    pending_sounds: Vec<SoundCue>,
    /// Queued resolved tactile pulses for the platform haptics driver.
    pending_haptics: Vec<HapticPulse>,
    /// IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher").
    pub exit_confirm_open: bool,
    pub exit_confirm_anim: Tween,
    /// IBM Carbon "USE AURA SU MANAGER?" modal when opening Root tab under another root app.
    pub su_manager_modal_open: bool,
    pub su_manager_modal_anim: Tween,
    /// Active multi-step AURA Universal Installer session (ROMs, Mods, Systemless Modules).
    pub installer: Option<InstallerSession>,
    /// AURA Online Hub ecosystem projects (auto-synced from `registry/registry.tsv`).
    pub hub_projects: Vec<HubProject>,
    /// True once the Online Hub has been refreshed live over the network in this session.
    pub hub_synced_online: bool,
    /// IBM Carbon Accordion expand/collapse state for Installer tab sections.
    pub installer_local_expanded: bool,
    pub installer_hub_expanded: bool,
    pub installer_templates_expanded: bool,
    /// Dynamic capability-driven schema rendered in the `Root` tab.
    pub root_schema: SettingSchema,
    /// Universal AURA daemon, bootguard, and localhost WebUI state in the `System` tab.
    pub runtime_state: RuntimeControlState,
    /// Currently expanded `AppList` setting key in the `Root` tab.
    pub expanded_app_list: Option<String>,
    /// Active confirmation modal state `(key, title, prompt)` for destructive/critical root actions.
    pub pending_confirm_action: Option<(String, String, String)>,
    /// IBM Carbon confirmation modal animation for root actions.
    pub root_confirm_anim: Tween,
    /// IBM Productive glide for active nav indicator (`0.0..4.0`).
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
            haptics: HapticSettings::default(),
            volume_current: 10,
            volume_max: 15,
            volume_hud_timer: 0.0,
            volume_hud_anim: Tween::settled(0.0),
            volume_tick_cooldown: 0.0,
            pending_sounds: Vec::new(),
            pending_haptics: Vec::new(),
            exit_confirm_open: false,
            exit_confirm_anim: Tween::settled(0.0),
            su_manager_modal_open: false,
            su_manager_modal_anim: Tween::settled(0.0),
            installer: None,
            hub_projects: default_hub_projects(),
            hub_synced_online: false,
            installer_local_expanded: true,
            installer_hub_expanded: true,
            installer_templates_expanded: false,
            root_schema: SettingSchema::simulated_demo(),
            runtime_state: RuntimeControlState::simulated(),
            expanded_app_list: None,
            pending_confirm_action: None,
            root_confirm_anim: Tween::settled(0.0),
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

    pub fn set_root_schema(&mut self, schema: SettingSchema) {
        self.root_schema = schema;
    }

    pub fn set_runtime_state(&mut self, state: RuntimeControlState) {
        self.runtime_state = state;
    }

    pub fn apply_setting_result(&mut self, res: SettingApplyResult) {
        if let Some(updated) = res.updated_schema {
            self.root_schema = updated;
        }
        if res.requires_reboot {
            self.root_schema.pending_reboot = true;
        }
        if !res.message.is_empty() {
            self.status_banner = Some(res.message);
        }
        if res.applied && res.key == "aura.takeover.replace_managers" {
            self.runtime_state.aura_su_manager_active = true;
            if self.active_tab != NavTab::Root {
                self.switch_tab(NavTab::Root);
            }
        }
        self.emit_sound(if res.applied {
            SoundCue::ActionConfirm
        } else {
            SoundCue::NavBack
        });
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

    /// Queue an IBM Sonic Brand sound cue (and its paired IBM tactile pulse) if permitted.
    pub fn emit_sound(&mut self, cue: SoundCue) {
        if self.audio.is_allowed(cue) && self.pending_sounds.len() < 8 {
            self.pending_sounds.push(cue);
        }
        self.emit_haptic(HapticCue::from_sound(cue));
    }

    /// Queue an IBM tactile vibration pulse if permitted by the user's haptics settings.
    pub fn emit_haptic(&mut self, cue: HapticCue) {
        if self.haptics.is_allowed(cue) && self.pending_haptics.len() < 8 {
            self.pending_haptics
                .push(cue.resolve(self.haptics.strength));
        }
    }

    /// Drain all queued sound cues for asynchronous playback by the platform backend.
    pub fn take_pending_sounds(&mut self) -> Vec<SoundCue> {
        std::mem::take(&mut self.pending_sounds)
    }

    /// Drain all queued tactile vibration pulses for the platform haptics backend.
    pub fn take_pending_haptics(&mut self) -> Vec<HapticPulse> {
        std::mem::take(&mut self.pending_haptics)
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
            || self.exit_confirm_anim.is_active()
            || self.su_manager_modal_anim.is_active()
            || self.root_confirm_anim.is_active()
            || self
                .installer
                .as_ref()
                .is_some_and(|i| i.step == InstallerStep::Executing)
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

    /// Open the IBM Carbon Universal Installer Wizard for a loaded manifest or template.
    pub fn open_installer_session(
        &mut self,
        manifest: WizardManifest,
        source_zip: Option<String>,
        sha256_short: Option<String>,
    ) {
        let session = InstallerSession::open(manifest, source_zip, sha256_short, &self.telemetry);
        self.active_tab = NavTab::Rescue;
        self.nav_indicator.start(
            NavTab::Rescue.index() as f32,
            0.16,
            IbmCurve::ProductiveStandard,
        );
        self.installer = Some(session);
        self.scroll.reset();
        self.view_transition
            .restart(0.0, 1.0, 0.28, IbmCurve::ExpressiveEntrance);
        self.emit_sound(SoundCue::NavForward);
    }

    /// Complete a live installation executed by `aura-pkg` and surface the result in the Wizard.
    pub fn finish_live_install(&mut self, logs: Vec<String>, ok: bool) {
        if let Some(inst) = &mut self.installer {
            inst.apply_execution_result(logs, ok);
        }
        self.emit_sound(if ok {
            SoundCue::ActionConfirm
        } else {
            SoundCue::NavBack
        });
    }

    /// Request the IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher").
    pub fn request_exit_modal(&mut self) {
        if !self.exit_confirm_open {
            self.exit_confirm_open = true;
            self.pressed_action = None;
            self.exit_confirm_anim
                .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
            self.emit_sound(SoundCue::TouchPluck);
        }
    }

    /// Dismiss the Exit Confirmation Modal smoothly.
    pub fn cancel_exit_modal(&mut self) {
        if self.exit_confirm_open {
            self.exit_confirm_open = false;
            self.pressed_action = None;
            self.exit_confirm_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// True when AURA is running in Android under another root manager app
    /// (KernelSU-Next, Magisk, APatch, etc.) and has not yet taken control as sole SU manager.
    pub fn root_requires_manager_takeover(&self) -> bool {
        matches!(
            self.root_schema.context,
            ExecutionContext::BootedAndroid | ExecutionContext::LocalhostWebUi
        ) && !self.runtime_state.aura_su_manager_active
            && self
                .root_schema
                .capabilities
                .family
                .is_some_and(|f| f != crate::RootFamily::None)
    }

    /// Open the "USE AURA SU MANAGER?" confirmation modal before revealing Root tab controls.
    pub fn request_su_manager_modal(&mut self) {
        if !self.su_manager_modal_open {
            self.su_manager_modal_open = true;
            self.pressed_action = None;
            self.su_manager_modal_anim
                .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
            self.emit_sound(SoundCue::TouchPluck);
        }
    }

    /// Dismiss the "USE AURA SU MANAGER?" modal smoothly.
    pub fn cancel_su_manager_modal(&mut self) {
        if self.su_manager_modal_open {
            self.su_manager_modal_open = false;
            self.pressed_action = None;
            self.su_manager_modal_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// Request the IBM Carbon Confirmation Modal for a critical root/rollback action.
    pub fn request_root_confirm_modal(&mut self, key: String, title: String, prompt: String) {
        self.pending_confirm_action = Some((key, title, prompt));
        self.pressed_action = None;
        self.root_confirm_anim
            .start(1.0, 0.20, IbmCurve::ExpressiveEntrance);
        self.emit_sound(SoundCue::TouchPluck);
    }

    /// Dismiss the root/rollback confirmation modal smoothly.
    pub fn cancel_root_confirm_modal(&mut self) {
        if self.pending_confirm_action.is_some() {
            self.pending_confirm_action = None;
            self.pressed_action = None;
            self.root_confirm_anim
                .start(0.0, 0.16, IbmCurve::ProductiveStandard);
            self.emit_sound(SoundCue::NavBack);
        }
    }

    /// Advance IBM animations, idle screensaver timer, kinetic canvas, splash, pulses, and scroll.
    pub fn tick(&mut self, dt_sec: f32) -> bool {
        let dt = dt_sec.clamp(0.001, 0.08);
        let mut changed = false;

        // Track idle time for automatic playful IBM Kinetic Screensaver
        // (Allowed over modal dialogs; only paused while splash, showcase, or an installer executes)
        let install_busy = self
            .installer
            .as_ref()
            .is_some_and(|i| i.step == InstallerStep::Executing);
        if self.screensaver_enabled
            && !self.splash.active
            && !self.screensaver_active
            && !self.kinetic.showcase_fullscreen
            && !install_busy
        {
            self.idle_seconds += dt;
            if self.idle_seconds >= self.screensaver_timeout_sec {
                self.enter_screensaver();
                changed = true;
            }
        }

        changed |= self.screensaver_choreo.advance(dt);
        changed |= self.exit_confirm_anim.advance(dt);
        changed |= self.su_manager_modal_anim.advance(dt);
        changed |= self.root_confirm_anim.advance(dt);
        changed |= self.kinetic.tick(dt, self.screensaver_choreo.value());

        if let Some(inst) = &mut self.installer {
            let was_exec = inst.step == InstallerStep::Executing;
            if inst.tick_dry_run(dt) {
                changed = true;
                if was_exec && inst.step == InstallerStep::Completed {
                    self.emit_sound(SoundCue::ActionConfirm);
                }
            }
        }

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

        // Hardware keys:
        // - Volume Up/Down ALWAYS adjust real hardware volume (Android & Recovery)
        // - Power button ALWAYS toggles the playful IBM Kinetic Screensaver ON / OFF!
        match event {
            InputEvent::KeyPress(KeyCode::VolumeUp) => {
                let next = self.adjust_volume(1);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyPress(KeyCode::VolumeDown) => {
                let next = self.adjust_volume(-1);
                return FrameOutcome::VolumeChanged(next);
            }
            InputEvent::KeyPress(KeyCode::Power) => {
                if self.splash.active {
                    self.splash.skip_to_exit();
                    return FrameOutcome::Redraw;
                }
                if self.screensaver_active {
                    self.wake_from_screensaver(None);
                } else if self.kinetic.showcase_fullscreen {
                    self.kinetic.showcase_fullscreen = false;
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                } else {
                    self.enter_screensaver();
                }
                return FrameOutcome::Redraw;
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
                if self.exit_confirm_open
                    || self.su_manager_modal_open
                    || self.pending_confirm_action.is_some()
                {
                    return FrameOutcome::Idle;
                }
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
                if self.exit_confirm_open {
                    self.cancel_exit_modal();
                    FrameOutcome::Redraw
                } else if self.su_manager_modal_open {
                    self.cancel_su_manager_modal();
                    FrameOutcome::Redraw
                } else if self.pending_confirm_action.is_some() {
                    self.cancel_root_confirm_modal();
                    FrameOutcome::Redraw
                } else if self.kinetic.showcase_fullscreen {
                    self.kinetic.showcase_fullscreen = false;
                    self.screensaver_choreo
                        .start(0.0, 0.58, IbmCurve::ExpressiveStandard);
                    self.emit_sound(SoundCue::ScreensaverWake);
                    FrameOutcome::Redraw
                } else if let Some(inst) = &self.installer {
                    if inst.step != InstallerStep::Executing {
                        self.installer = None;
                        self.scroll.reset();
                        self.emit_sound(SoundCue::NavBack);
                    }
                    FrameOutcome::Redraw
                } else if self.active_tab != NavTab::Overview {
                    self.switch_tab(NavTab::Overview);
                    FrameOutcome::Redraw
                } else {
                    self.request_exit_modal();
                    FrameOutcome::Redraw
                }
            }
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
                if tab == NavTab::Root && self.root_requires_manager_takeover() {
                    self.request_su_manager_modal();
                } else if self.active_tab == tab {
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
                } else {
                    self.emit_haptic(HapticCue::TouchTap);
                }
                FrameOutcome::Redraw
            }
            UiAction::ToggleHapticCategory(cat) => {
                let now_on = self.haptics.toggle_category(cat);
                if now_on {
                    let preview = match cat {
                        HapticCategory::Master => HapticCue::ActionConfirm,
                        HapticCategory::Touch => HapticCue::TouchTap,
                        HapticCategory::Confirm => HapticCue::ActionConfirm,
                        HapticCategory::Screensaver => HapticCue::SplashPulse,
                    };
                    self.emit_haptic(preview);
                }
                if self.audio.is_allowed(SoundCue::TouchPluck) && self.pending_sounds.len() < 8 {
                    self.pending_sounds.push(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::SetHapticStrength(strength) => {
                self.haptics.strength = strength;
                self.haptics.master_enabled = true;
                self.emit_haptic(HapticCue::ActionConfirm);
                if self.audio.is_allowed(SoundCue::TouchPluck) && self.pending_sounds.len() < 8 {
                    self.pending_sounds.push(SoundCue::TouchPluck);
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
            UiAction::OpenTemplate(kind) => {
                let manifest = match kind {
                    PackageKind::SystemlessModule => WizardManifest::template_systemless_module(),
                    PackageKind::SystemMod => WizardManifest::template_system_mod(),
                    PackageKind::CustomRom => WizardManifest::template_custom_rom(),
                };
                self.open_installer_session(manifest, None, None);
                FrameOutcome::Redraw
            }
            UiAction::OpenZipPackage(idx) => {
                if let Some(path) = self.telemetry.downloads.get(idx).map(|d| d.path.clone()) {
                    self.emit_sound(SoundCue::TouchPluck);
                    return FrameOutcome::OpenZipPackage(path);
                }
                FrameOutcome::Idle
            }
            UiAction::ToggleInstallerSection(section) => {
                match section {
                    InstallerSection::LocalPackages => {
                        self.installer_local_expanded = !self.installer_local_expanded;
                    }
                    InstallerSection::OnlineHub => {
                        self.installer_hub_expanded = !self.installer_hub_expanded;
                    }
                    InstallerSection::Templates => {
                        self.installer_templates_expanded = !self.installer_templates_expanded;
                    }
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RefreshOnlineHub => {
                self.emit_sound(SoundCue::TouchPluck);
                self.status_banner = Some("Syncing AURA Online Hub registry...".into());
                FrameOutcome::RefreshOnlineHub
            }
            UiAction::InstallHubProject(idx) => {
                if let Some(proj) = self.hub_projects.get(idx).cloned() {
                    self.emit_sound(SoundCue::TouchPluck);
                    self.status_banner = Some(format!(
                        "Online Hub: {} ({} · {} MB)",
                        proj.name, proj.tag, proj.size_mb
                    ));
                    return FrameOutcome::DownloadHubProject(proj);
                }
                FrameOutcome::Idle
            }
            UiAction::InstallerClose => {
                if self
                    .installer
                    .as_ref()
                    .is_some_and(|i| i.step != InstallerStep::Executing)
                {
                    self.installer = None;
                    self.scroll.reset();
                    self.view_transition
                        .restart(0.0, 1.0, 0.24, IbmCurve::ExpressiveEntrance);
                    self.emit_sound(SoundCue::NavBack);
                    return FrameOutcome::Redraw;
                }
                FrameOutcome::Idle
            }
            UiAction::InstallerNext => {
                if let Some(inst) = &mut self.installer {
                    match inst.step {
                        InstallerStep::Preflight => {
                            if !inst.has_blocking_failure() || inst.dry_run {
                                inst.step = if inst.options.is_empty() {
                                    InstallerStep::Review
                                } else {
                                    InstallerStep::Configure
                                };
                                self.scroll.reset();
                                self.emit_sound(SoundCue::NavForward);
                            }
                        }
                        InstallerStep::Configure => {
                            inst.step = InstallerStep::Review;
                            self.scroll.reset();
                            self.emit_sound(SoundCue::NavForward);
                        }
                        _ => {}
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerBack => {
                if let Some(inst) = &mut self.installer {
                    match inst.step {
                        InstallerStep::Configure => {
                            inst.step = InstallerStep::Preflight;
                            self.scroll.reset();
                            self.emit_sound(SoundCue::NavBack);
                        }
                        InstallerStep::Review => {
                            inst.step = if inst.options.is_empty() {
                                InstallerStep::Preflight
                            } else {
                                InstallerStep::Configure
                            };
                            self.scroll.reset();
                            self.emit_sound(SoundCue::NavBack);
                        }
                        _ => {}
                    }
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerToggleDryRun => {
                if let Some(inst) = &mut self.installer
                    && inst.source_zip.is_some()
                {
                    inst.dry_run = !inst.dry_run;
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerToggleOption(idx) => {
                if let Some(inst) = &mut self.installer {
                    inst.toggle_option(idx);
                    self.emit_sound(SoundCue::TouchPluck);
                }
                FrameOutcome::Redraw
            }
            UiAction::InstallerStart => {
                if let Some(inst) = &mut self.installer {
                    inst.begin_execution();
                    self.scroll.reset();
                    if !inst.dry_run
                        && let Some(zip_path) = inst.source_zip.clone()
                    {
                        let manifest = Box::new(inst.manifest.clone());
                        let props = inst.selected_prop_overrides();
                        let dirs = inst.selected_extract_dirs();
                        self.emit_sound(SoundCue::ActionConfirm);
                        return FrameOutcome::ExecuteLiveInstall {
                            zip_path,
                            manifest,
                            props,
                            dirs,
                        };
                    }
                    self.emit_sound(SoundCue::ActionConfirm);
                }
                FrameOutcome::Redraw
            }
            UiAction::ApplySetting { key, value } => {
                let ctx = self.root_schema.context;
                let mut found_title = None;
                let mut blocked = false;
                let mut requires_reboot = false;

                for group in &mut self.root_schema.groups {
                    if let Some(item) = group.items.iter_mut().find(|i| i.key == key) {
                        if !item.availability.is_interactive_in(ctx) {
                            blocked = true;
                            found_title = Some(item.title.clone());
                            break;
                        }
                        found_title = Some(item.title.clone());
                        requires_reboot = item.reboot != RebootRequirement::None;
                        match (&mut item.control, &value) {
                            (SettingControl::Toggle { value: cur }, SettingValue::Bool(next)) => {
                                *cur = *next;
                            }
                            (
                                SettingControl::Select { value: cur, .. },
                                SettingValue::String(next),
                            ) => {
                                *cur = next.clone();
                            }
                            (
                                SettingControl::AppList {
                                    selected_count,
                                    entries,
                                    ..
                                },
                                SettingValue::AppToggle {
                                    package_name,
                                    enabled,
                                },
                            ) => {
                                for entry in entries.iter_mut() {
                                    if entry.package_name == *package_name {
                                        entry.selected = *enabled;
                                    }
                                }
                                *selected_count = entries.iter().filter(|e| e.selected).count();
                            }
                            (
                                SettingControl::Secret {
                                    configured,
                                    masked_preview,
                                    ..
                                },
                                SettingValue::SecretRotate { new_secret },
                            ) => {
                                *configured = true;
                                *masked_preview = if new_secret.len() >= 4 {
                                    let head: String = new_secret.chars().take(2).collect();
                                    let tail: String = new_secret
                                        .chars()
                                        .rev()
                                        .take(2)
                                        .collect::<String>()
                                        .chars()
                                        .rev()
                                        .collect();
                                    format!("{head}****{tail} (0600 FBE)")
                                } else {
                                    "Rotated (0600 FBE)".into()
                                };
                            }
                            _ => {}
                        }
                        break;
                    }
                }

                if blocked {
                    self.emit_sound(SoundCue::NavBack);
                    let label = found_title.unwrap_or_else(|| key.clone());
                    self.status_banner = Some(format!("{label}: BOOTMODE ONLY"));
                    return FrameOutcome::Redraw;
                }

                if requires_reboot {
                    self.root_schema.pending_reboot = true;
                }
                let label = found_title.unwrap_or_else(|| key.clone());
                self.status_banner = Some(format!("Root setting queued: {label}"));
                self.emit_sound(SoundCue::ActionConfirm);
                FrameOutcome::ApplyRootSetting { key, value }
            }
            UiAction::ToggleAppListExpanded(key) => {
                if self.expanded_app_list.as_deref() == Some(key.as_str()) {
                    self.expanded_app_list = None;
                } else {
                    self.expanded_app_list = Some(key);
                }
                self.emit_sound(SoundCue::TouchPluck);
                FrameOutcome::Redraw
            }
            UiAction::RequestConfirmSettingAction { key, title, prompt } => {
                self.request_root_confirm_modal(key, title, prompt);
                FrameOutcome::Redraw
            }
            UiAction::CancelConfirmSettingAction => {
                self.cancel_root_confirm_modal();
                FrameOutcome::Redraw
            }
            UiAction::ConfirmSettingAction => {
                let Some((key, title, _prompt)) = self.pending_confirm_action.take() else {
                    return FrameOutcome::Idle;
                };
                self.pressed_action = None;
                self.root_confirm_anim
                    .start(0.0, 0.16, IbmCurve::ProductiveStandard);
                self.emit_sound(SoundCue::ActionConfirm);
                if key == "aura.rollback.restore" {
                    if let Some(snapshot_id) = self.runtime_state.latest_snapshot_id.clone() {
                        self.status_banner = Some(format!("Restoring snapshot {snapshot_id}..."));
                        return FrameOutcome::RestoreSnapshot { snapshot_id };
                    }
                    self.status_banner = Some("No snapshot available to restore.".into());
                    return FrameOutcome::Redraw;
                }
                self.status_banner = Some(format!("Action confirmed: {title}"));
                FrameOutcome::ApplyRootSetting {
                    key,
                    value: SettingValue::Trigger,
                }
            }
            UiAction::ToggleWebUi => {
                if self.root_schema.context == ExecutionContext::CustomRecovery {
                    self.emit_sound(SoundCue::NavBack);
                    self.status_banner = Some("Localhost WebUI: BOOTMODE ONLY".into());
                    return FrameOutcome::Redraw;
                }
                self.runtime_state.webui_enabled = !self.runtime_state.webui_enabled;
                let enabled = self.runtime_state.webui_enabled;
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some(format!(
                    "Localhost WebUI (127.0.0.1:{}): {}",
                    self.runtime_state.webui_port,
                    if enabled { "ON" } else { "OFF" }
                ));
                FrameOutcome::WebUiControl {
                    action: if enabled { "start" } else { "stop" }.into(),
                    port: Some(self.runtime_state.webui_port),
                }
            }
            UiAction::RotateWebUiToken => {
                if self.root_schema.context == ExecutionContext::CustomRecovery {
                    self.emit_sound(SoundCue::NavBack);
                    self.status_banner = Some("Localhost WebUI token: BOOTMODE ONLY".into());
                    return FrameOutcome::Redraw;
                }
                self.emit_sound(SoundCue::ActionConfirm);
                self.status_banner = Some("Rotating 256-bit WebUI session token...".into());
                FrameOutcome::WebUiControl {
                    action: "rotate_token".into(),
                    port: Some(self.runtime_state.webui_port),
                }
            }
            UiAction::ReplaySplash => {
                self.active_tab = NavTab::Overview;
                self.nav_indicator = Tween::settled(0.0);
                self.start_splash();
                FrameOutcome::Redraw
            }
            UiAction::RequestExit => {
                self.request_exit_modal();
                FrameOutcome::Redraw
            }
            UiAction::CancelExit => {
                self.cancel_exit_modal();
                FrameOutcome::Redraw
            }
            UiAction::ConfirmExit => FrameOutcome::Exit,
            UiAction::CancelSuManagerTakeover => {
                self.cancel_su_manager_modal();
                FrameOutcome::Redraw
            }
            UiAction::ConfirmSuManagerTakeover => {
                self.su_manager_modal_open = false;
                self.pressed_action = None;
                self.su_manager_modal_anim
                    .start(0.0, 0.16, IbmCurve::ProductiveStandard);
                self.emit_sound(SoundCue::ActionConfirm);
                let method = self.root_schema.capabilities.display_root_method();
                self.status_banner = Some(format!("Taking control over {method}..."));
                FrameOutcome::ApplyRootSetting {
                    key: "aura.takeover.replace_managers".into(),
                    value: SettingValue::Trigger,
                }
            }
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

    #[test]
    fn power_toggles_screensaver_and_exit_requires_confirmation() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        let _ = app.render_display_list();

        // Power button starts Screensaver (never exits AURA!)
        assert_eq!(
            app.handle_event(InputEvent::KeyPress(KeyCode::Power)),
            FrameOutcome::Redraw
        );
        assert!(app.screensaver_active);

        // Power button again wakes Screensaver cleanly
        assert_eq!(
            app.handle_event(InputEvent::KeyPress(KeyCode::Power)),
            FrameOutcome::Redraw
        );
        assert!(!app.screensaver_active);

        // Tap top-right Exit button -> opens Confirmation Modal (NOT immediate Exit!)
        let ex = (app.metrics.top_exit_btn.x + 20.0) as i32;
        let ey = (app.metrics.top_exit_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: ex, y: ey }),
            FrameOutcome::Redraw
        );
        assert!(app.exit_confirm_open);

        // Render modal & verify Cancel / Confirm hit regions exist and underlying hits are blocked
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let cancel_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::CancelExit)
            .expect("cancel hit region")
            .0;
        let confirm_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ConfirmExit)
            .expect("confirm hit region")
            .0;

        // Cancel dismisses modal cleanly
        assert_eq!(
            app.handle_event(InputEvent::TouchUp {
                x: (cancel_rect.x + cancel_rect.w * 0.5) as i32,
                y: (cancel_rect.y + cancel_rect.h * 0.5) as i32,
            }),
            FrameOutcome::Redraw
        );
        assert!(!app.exit_confirm_open);

        // Re-open & confirm exit
        app.request_exit_modal();
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        assert_eq!(
            app.handle_event(InputEvent::TouchUp {
                x: (confirm_rect.x + confirm_rect.w * 0.5) as i32,
                y: (confirm_rect.y + confirm_rect.h * 0.5) as i32,
            }),
            FrameOutcome::Exit
        );
    }

    #[test]
    fn installer_template_wizard_end_to_end() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.open_installer_session(WizardManifest::template_systemless_module(), None, None);
        assert_eq!(app.active_tab, NavTab::Rescue);
        assert_eq!(
            app.installer.as_ref().unwrap().step,
            InstallerStep::Preflight
        );
        assert!(app.render_into_cached().is_some());

        // Preflight -> Configure (checkbox toggle on systemless module template)
        app.installer.as_mut().unwrap().step = InstallerStep::Configure;
        let _ = app.render_display_list();
        let before = app.installer.as_ref().unwrap().options[0].selected;
        app.installer.as_mut().unwrap().toggle_option(0);
        assert_ne!(app.installer.as_ref().unwrap().options[0].selected, before);

        // Radio group exclusivity on Custom ROM template
        app.open_installer_session(WizardManifest::template_custom_rom(), None, None);
        app.installer.as_mut().unwrap().step = InstallerStep::Configure;
        let _ = app.render_display_list();
        let radio_indices: Vec<usize> = app
            .installer
            .as_ref()
            .unwrap()
            .options
            .iter()
            .enumerate()
            .filter_map(|(i, o)| o.radio_group.is_some().then_some(i))
            .collect();
        assert!(radio_indices.len() >= 2);
        app.installer
            .as_mut()
            .unwrap()
            .toggle_option(radio_indices[1]);
        assert!(app.installer.as_ref().unwrap().options[radio_indices[1]].selected);
        assert!(!app.installer.as_ref().unwrap().options[radio_indices[0]].selected);

        // Review -> Executing -> Completed via tick_dry_run
        app.installer.as_mut().unwrap().begin_execution();
        assert!(app.render_into_cached().is_some());
        for _ in 0..90 {
            app.tick(0.05);
        }
        let inst = app.installer.as_ref().unwrap();
        assert_eq!(inst.step, InstallerStep::Completed);
        assert!(inst.succeeded);
        assert!(app.render_into_cached().is_some());
    }

    #[test]
    fn root_tab_prompts_su_manager_modal_under_other_root_app_and_unlocks_on_confirm() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.root_schema.context = ExecutionContext::BootedAndroid;
        app.root_schema.capabilities.family = Some(crate::RootFamily::KernelSu);
        app.root_schema.capabilities.variant = Some(crate::RootVariant::KernelSuNext);
        app.runtime_state.aura_su_manager_active = false;
        assert!(app.root_requires_manager_takeover());
        assert_eq!(
            app.root_schema.capabilities.display_root_method(),
            "KernelSU-Next"
        );

        // Render initial overview so nav hit regions exist
        let _ = app.render_display_list();
        let root_nav = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::SelectTab(NavTab::Root))
            .expect("Root tab hit region")
            .0;

        // Tapping Root tab opens USE AURA SU MANAGER? modal without switching to Root tab
        app.handle_event(InputEvent::TouchUp {
            x: (root_nav.x + root_nav.w * 0.5) as i32,
            y: (root_nav.y + root_nav.h * 0.5) as i32,
        });
        assert!(app.su_manager_modal_open);
        assert_eq!(app.active_tab, NavTab::Overview);

        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let cancel_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::CancelSuManagerTakeover)
            .expect("cancel hit region")
            .0;
        let confirm_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ConfirmSuManagerTakeover)
            .expect("confirm hit region")
            .0;

        // Cancel dismisses modal cleanly and stays on Overview
        app.handle_event(InputEvent::TouchUp {
            x: (cancel_rect.x + cancel_rect.w * 0.5) as i32,
            y: (cancel_rect.y + cancel_rect.h * 0.5) as i32,
        });
        assert!(!app.su_manager_modal_open);
        assert_eq!(app.active_tab, NavTab::Overview);

        // Re-open and confirm -> triggers aura.takeover.replace_managers
        app.request_su_manager_modal();
        for _ in 0..8 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        let outcome = app.handle_event(InputEvent::TouchUp {
            x: (confirm_rect.x + confirm_rect.w * 0.5) as i32,
            y: (confirm_rect.y + confirm_rect.h * 0.5) as i32,
        });
        assert_eq!(
            outcome,
            FrameOutcome::ApplyRootSetting {
                key: "aura.takeover.replace_managers".into(),
                value: SettingValue::Trigger,
            }
        );
        assert!(!app.su_manager_modal_open);

        // Applying successful takeover unlocks Root tab and switches to it
        app.apply_setting_result(SettingApplyResult {
            key: "aura.takeover.replace_managers".into(),
            applied: true,
            requires_reboot: false,
            message: "AURA is now sole root manager".into(),
            updated_schema: None,
        });
        assert!(app.runtime_state.aura_su_manager_active);
        assert!(!app.root_requires_manager_takeover());
        assert_eq!(app.active_tab, NavTab::Root);
    }

    #[test]
    fn root_tab_in_recovery_renders_boot_into_android_and_aurasu_notice() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.root_schema.context = ExecutionContext::CustomRecovery;
        app.runtime_state.aura_su_manager_active = false;
        assert!(!app.root_requires_manager_takeover());

        app.switch_tab(NavTab::Root);
        assert_eq!(app.active_tab, NavTab::Root);
        assert!(!app.su_manager_modal_open);
        for _ in 0..12 {
            app.tick(0.04);
        }
        let _ = app.render_display_list();
        // Should have an Installer CTA button inside the content viewport
        let open_installer = app
            .hit_regions
            .iter()
            .find(|(rect, a)| {
                *a == UiAction::SelectTab(NavTab::Rescue)
                    && app
                        .metrics
                        .content_viewport
                        .contains(rect.x + rect.w * 0.5, rect.y + rect.h * 0.5)
            })
            .expect("Open Installer CTA in Recovery Root tab")
            .0;
        app.handle_event(InputEvent::TouchUp {
            x: (open_installer.x + open_installer.w * 0.5) as i32,
            y: (open_installer.y + open_installer.h * 0.5) as i32,
        });
        assert_eq!(app.active_tab, NavTab::Rescue);
        assert!(app.render_into_cached().is_some());
    }

    #[test]
    fn installer_sections_expand_collapse_with_templates_at_bottom() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.switch_tab(NavTab::Rescue);
        assert!(app.installer_local_expanded);
        assert!(app.installer_hub_expanded);
        assert!(!app.installer_templates_expanded);

        let _ = app.render_display_list();
        let local_y = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::LocalPackages))
            .expect("Local Packages accordion header")
            .0
            .y;
        let hub_y = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::OnlineHub))
            .expect("Online Hub accordion header")
            .0
            .y;
        let tpl_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::Templates))
            .expect("Templates accordion header")
            .0;
        assert!(local_y < hub_y);
        assert!(hub_y < tpl_rect.y);

        // Expand Templates section via tap
        app.handle_event(InputEvent::TouchUp {
            x: (tpl_rect.x + tpl_rect.w * 0.5) as i32,
            y: (tpl_rect.y + tpl_rect.h * 0.5) as i32,
        });
        assert!(app.installer_templates_expanded);
        assert!(app.render_into_cached().is_some());

        // Collapse Local Packages & Online Hub via tap
        let _ = app.render_display_list();
        let local_rect = app
            .hit_regions
            .iter()
            .find(|(_, a)| *a == UiAction::ToggleInstallerSection(InstallerSection::LocalPackages))
            .unwrap()
            .0;
        app.handle_event(InputEvent::TouchUp {
            x: (local_rect.x + local_rect.w * 0.5) as i32,
            y: (local_rect.y + local_rect.h * 0.5) as i32,
        });
        assert!(!app.installer_local_expanded);
    }

    #[test]
    fn screensaver_activates_while_exit_or_su_manager_modal_is_open() {
        let mut app = AuraApp::new(WizardManifest::builtin_demo(), 1440, 3120);
        app.screensaver_enabled = true;
        app.screensaver_timeout_sec = 5.0;

        // Open CONFIRM EXIT modal and let idle timer elapse -> screensaver activates!
        app.request_exit_modal();
        assert!(app.exit_confirm_open);
        for _ in 0..80 {
            app.tick(0.08);
        }
        assert!(app.screensaver_active);
        assert!(app.exit_confirm_open);
        assert!(app.render_into_cached().is_some());

        // Waking restores UI with modal still intact
        app.handle_event(InputEvent::TouchDown { x: 400, y: 800 });
        assert!(!app.screensaver_active);
        assert!(app.exit_confirm_open);

        // Same for USE AURA SU MANAGER? modal
        app.cancel_exit_modal();
        app.request_su_manager_modal();
        assert!(app.su_manager_modal_open);
        for _ in 0..80 {
            app.tick(0.08);
        }
        assert!(app.screensaver_active);
        assert!(app.su_manager_modal_open);
        assert!(app.render_into_cached().is_some());
    }
}
