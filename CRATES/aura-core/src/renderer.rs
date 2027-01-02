//! Pure IBM Design Language / Carbon v11 Vector Renderer emitting compact GPU `DisplayList`s.
//!
//! Features:
//! - Endless 5-chapter generative IBM Kinetic Canvas background (and Fullscreen Showcase mode)
//! - Playful IBM 8-Bar + monumental `A U R A` Splashscreen with Expressive curtain handoff
//! - Strictly architectural `0px` corners, IBM 2x Grid (`8dp` mini-unit), `3dp` IBM Blue 60 rails
//! - Smooth animated IBM theme cross-morph (`Gray 100` / `Gray 90` / `Gray 10` / `White`)
//! - Staggered Expressive card cascades, gliding selection rails, tactile press highlights,
//!   and playful IBM geometric touch pulses.

use tiny_skia::Pixmap;

use crate::app::{AuraApp, InstallerSection, NavTab, UiAction};
use crate::audio::SoundCategory;
use crate::capability::{
    CapabilityAvailability, CapabilityId, CapabilityReasonBadge, capability_for_setting_key,
    route_is_limited,
};
use crate::cloud_backup::{BackupUiMode, BackupWizardStep, CloudBackupPreset, FilesSubtab};
use crate::command_palette::{QUICK_FILTER_CHIPS, search_commands};
use crate::display_list::DisplayList;
use crate::grants_ui::RootSubtab;
use crate::haptics::{HapticCategory, HapticStrength};
use crate::i18n::Language;
use crate::icons::{CarbonIcon, draw_hamburger_morph, draw_icon};
use crate::installer::{CheckStatus, InstallerSession, InstallerStep};
use crate::layout::{NavPlacement, Rect, Rotation};
use crate::motion::{IbmCurve, stagger_progress};
use crate::nav::{NavAnimationMode, NavGroup};
use crate::onboarding::{OnboardingStep, WorkspaceProfile};
use crate::resolver::InstallStrategy;
use crate::schema::PackageKind;
use crate::seamless::{KineticCurtainPhase, SeamlessTier};
use crate::settings::{
    AppListMode, BadgeTone, ExecutionContext, RebootRequirement, RootFamily, RootVariant,
    SettingAvailability, SettingControl, SettingItem, SettingValue,
};
use crate::theme::{Palette, Rgba, ThemeId, ibm};
use crate::typography::{FontFace, line_height, measure_text, truncate_to_width, wrap_lines};

/// Complete rendered CPU frame plus exact hit-test regions & scroll ceiling.
pub type RenderOutput = (Pixmap, Vec<(Rect, UiAction)>, f32);

/// Convenience wrapper returning an owned `Pixmap` (backward-compatible API for CLI/tests).
pub fn render_shell(app: &AuraApp) -> Option<RenderOutput> {
    let mut dl = DisplayList::new(app.metrics.width, app.metrics.height);
    let (hits, max_scroll) = render_shell_to_display_list(app, &mut dl);
    let mut pix = Pixmap::new(app.metrics.width, app.metrics.height)?;
    dl.rasterize_into(&mut pix);
    Some((pix, hits, max_scroll))
}

/// Emit the entire IBM Carbon UI Shell (plus generative kinetic canvas, splash overlay & pulses)
/// into `dl`, returning hit-test regions and scroll ceiling.
pub fn render_shell_to_display_list(
    app: &AuraApp,
    dl: &mut DisplayList,
) -> (Vec<(Rect, UiAction)>, f32) {
    let m = app.metrics;
    let pal = app.active_palette();
    dl.reset(m.width, m.height);
    dl.clear(pal.background);

    let mut hits: Vec<(Rect, UiAction)> = Vec::with_capacity(48);
    let dp = m.dp;
    let clip_content = (
        m.content_viewport.y,
        m.content_viewport.y + m.content_viewport.h,
    );

    let splash_opaque = app.splash.active && app.splash.exit_t() <= 0.001;
    let mut max_scroll = 0.0f32;

    if !splash_opaque {
        // 0. Endless Generative IBM Design Philosophy Kinetic Canvas behind/in front of the UI
        app.kinetic.render(
            dl,
            m.width as f32,
            m.height as f32,
            dp,
            pal,
            app.theme.is_dark(),
        );

        let ss = app
            .screensaver_choreo
            .value()
            .max(app.kinetic_curtain.ui_parting_factor())
            .clamp(0.0, 1.0);
        let ui_visible = ss < 0.995;

        if ui_visible {
            let scroll_y = app.scroll.offset;
            let tf = app.nav_transition.sample();
            let rot_active = app.rotation_anim.is_active();
            let rot_k = app.rotation_anim.value();
            let rot_raw = app.rotation_anim.raw_progress();
            let rot_rem = if rot_active { 1.0 - rot_k } else { 0.0 };
            let rot_arc = if rot_active {
                (std::f32::consts::PI * rot_raw).sin()
            } else {
                0.0
            };
            let rot_dx = rot_rem * app.rotation_dir * 54.0 * dp;
            let rot_dy = rot_arc * 18.0 * dp;
            let rot_scale = 1.0 - rot_rem * 0.10;
            let rot_alpha = if rot_active {
                (0.35 + rot_raw * 0.65).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let scale_kick = app.scale_visual_kick.value();
            let shell_pulse = app.shell_pulse.value();

            // 1. Main scrollable content view (parts playfully outward when ss > 0,
            //    and animates dynamically during nav / scale / rotation / feature transitions!)
            let vp = m.content_viewport;
            dl.push_clip(vp);
            if ss < 0.01 {
                let c_tx = tf.content_dx_dp * dp + rot_dx;
                let c_ty = tf.content_dy_dp * dp + rot_dy;
                let c_scale = tf.content_scale * scale_kick * shell_pulse * rot_scale;
                let c_alpha = tf.content_alpha * rot_alpha;
                dl.set_transform(
                    c_tx,
                    c_ty,
                    c_scale,
                    vp.x + vp.w * 0.5,
                    vp.y + vp.h * 0.5,
                    c_alpha,
                );
            }
            let content_total_h = if app.kiosk_mode {
                if let Some(dios) = &app.dios_setup {
                    render_dios_setup(dl, app, dios, pal, scroll_y, clip_content, ss, &mut hits)
                } else if let Some(setup) = &app.setup_wizard {
                    render_setup_wizard(dl, app, setup, pal, scroll_y, clip_content, ss, &mut hits)
                } else if let Some(session) = &app.installer {
                    render_installer_wizard(
                        dl,
                        app,
                        session,
                        pal,
                        scroll_y,
                        clip_content,
                        ss,
                        &mut hits,
                    )
                } else {
                    render_rescue(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                }
            } else {
                match app.active_tab {
                    NavTab::Overview => {
                        render_overview(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Root => {
                        render_root(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Modules => {
                        render_modules(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Rescue => {
                        render_rescue(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Terminal => {
                        render_terminal(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Linux => {
                        render_linux(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::Files => {
                        render_files(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::DeskInstrument => {
                        render_desk_instrument(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                    NavTab::SlotsAndStorage => render_slots_and_storage(
                        dl,
                        app,
                        pal,
                        scroll_y,
                        clip_content,
                        ss,
                        &mut hits,
                    ),
                    NavTab::RecoveryAndSeamless => render_recovery_and_seamless(
                        dl,
                        app,
                        pal,
                        scroll_y,
                        clip_content,
                        ss,
                        &mut hits,
                    ),
                    NavTab::SecurityAndHardware => render_security_and_hardware(
                        dl,
                        app,
                        pal,
                        scroll_y,
                        clip_content,
                        ss,
                        &mut hits,
                    ),
                    NavTab::System => {
                        render_system(dl, app, pal, scroll_y, clip_content, ss, &mut hits)
                    }
                }
            };
            dl.reset_transform();
            dl.pop_clip();
            let osk_h = if app.osk.is_visible() {
                crate::osk::osk_panel_rect(m).h * app.osk.anim.value().clamp(0.0, 1.0)
            } else {
                0.0
            };
            max_scroll = (content_total_h + osk_h - m.content_viewport.h).max(0.0);

            // 1b. Expressive NavTransitionEngine visual accents (KineticFlight / CarbonPulse / DeckSwing)
            if tf.active && ss < 0.25 {
                if let Some((rt, dir)) = tf.ribbon_sweep {
                    let sweep_alpha = ((1.0 - rt) * 0.42).clamp(0.0, 1.0);
                    let cols = [ibm::BLUE_60, ibm::CYAN_40, ibm::TEAL_40];
                    for (i, col) in cols.iter().enumerate() {
                        let local = ((rt - i as f32 * 0.06) / 0.82).clamp(0.0, 1.0);
                        let ease = IbmCurve::ExpressiveEntrance.sample(local);
                        let bar_h = ((4.0 - i as f32) * dp).max(1.5);
                        let bar_w = vp.w * (0.48 - i as f32 * 0.09) * (1.0 - local * 0.35);
                        let bx = if dir >= 0.0 {
                            vp.x - bar_w * 0.35 + ease * (vp.w + bar_w * 0.5)
                        } else {
                            vp.x + vp.w + bar_w * 0.35 - ease * (vp.w + bar_w * 0.5)
                        };
                        let by = vp.y + i as f32 * (bar_h + 2.0 * dp);
                        dl.fill_rect(
                            Rect::new(bx, by, bar_w, bar_h),
                            alpha_scale(*col, sweep_alpha * (1.0 - local * 0.7)),
                        );
                    }
                }
                if let Some((ct, origin_y_ratio)) = tf.kinetic_chip {
                    let start_x = m.nav_bar.x + m.nav_bar.w * 0.45;
                    let start_y = m.nav_bar.y + m.nav_bar.h * origin_y_ratio;
                    let end_x = vp.x + 32.0 * dp;
                    let end_y = vp.y + 30.0 * dp;
                    let arc = (std::f32::consts::PI * ct).sin();
                    let cx = start_x + (end_x - start_x) * tf.eased_t + arc * 52.0 * dp;
                    let cy = start_y + (end_y - start_y) * tf.eased_t - arc * 32.0 * dp;
                    let chip_alpha = (1.0 - ct).clamp(0.0, 1.0) * 0.94;
                    let cw = (68.0 * dp * (1.0 - ct * 0.42)).max(16.0 * dp);
                    let ch = (7.0 * dp).round();
                    // Dual comet trail blocks behind arcing chip
                    dl.fill_rect(
                        Rect::new(
                            cx - cw * 1.15,
                            cy + 2.0 * dp,
                            cw * 0.55,
                            (ch - 2.0 * dp).max(2.0),
                        ),
                        alpha_scale(ibm::CYAN_40, chip_alpha * 0.28),
                    );
                    dl.fill_rect(
                        Rect::new(cx - cw * 0.60, cy, cw * 0.70, ch),
                        alpha_scale(pal.link_primary, chip_alpha * 0.52),
                    );
                    dl.fill_rect(
                        Rect::new(cx, cy, cw, ch),
                        alpha_scale(pal.interactive, chip_alpha),
                    );
                }
                if let Some((pt, origin_y_ratio)) = tf.carbon_pulse {
                    let ox = vp.x + 18.0 * dp;
                    let oy = vp.y + vp.h * origin_y_ratio;
                    let max_r = vp.w.max(vp.h) * 0.78;
                    for ring in 0..3 {
                        let local = ((pt - ring as f32 * 0.11) / 0.78).clamp(0.0, 1.0);
                        if local <= 0.0 || local >= 1.0 {
                            continue;
                        }
                        let e = IbmCurve::ExpressiveEntrance.sample(local);
                        let cur_r = (20.0 * dp + max_r * e).max(16.0 * dp);
                        let p_alpha = ((1.0 - local) * (0.58 - ring as f32 * 0.14)).clamp(0.0, 1.0);
                        let col = if ring == 1 {
                            pal.link_primary
                        } else {
                            pal.interactive
                        };
                        dl.stroke_rect(
                            Rect::new(ox - cur_r * 0.28, oy - cur_r * 0.5, cur_r, cur_r),
                            ((2.5 - ring as f32 * 0.6) * dp).max(1.2),
                            alpha_scale(col, p_alpha),
                        );
                    }
                    let cross_a = ((1.0 - pt) * 0.24).clamp(0.0, 1.0);
                    dl.fill_rect(
                        Rect::new(vp.x, oy, vp.w * tf.eased_t, (1.0 * dp).max(1.0)),
                        alpha_scale(pal.link_primary, cross_a),
                    );
                }
                if let Some((st, dir)) = tf.deck_shutter {
                    let s_alpha = ((std::f32::consts::PI * st).sin() * 0.42).clamp(0.0, 1.0);
                    let edge_x = if dir >= 0.0 {
                        vp.x + vp.w * (1.0 - tf.eased_t)
                    } else {
                        vp.x + vp.w * tf.eased_t
                    };
                    let seam_w = (3.0 * dp).max(2.0);
                    let shadow_w = (28.0 * dp).round();
                    let sx = if dir >= 0.0 {
                        edge_x - shadow_w
                    } else {
                        edge_x
                    };
                    dl.fill_rect(
                        Rect::new(sx, vp.y, shadow_w, vp.h),
                        alpha_scale(ibm::GRAY_100, s_alpha * 0.65),
                    );
                    dl.fill_rect(
                        Rect::new(edge_x - seam_w * 0.5, vp.y, seam_w, vp.h),
                        alpha_scale(pal.interactive, s_alpha),
                    );
                }
            }

            // 1b-bis. Architectural corner registration brackets on Scale / Rotation transitions
            let bracket_env = if rot_active {
                (1.0 - rot_raw).clamp(0.0, 1.0)
            } else if app.scale_visual_kick.is_active() {
                (1.0 - app.scale_visual_kick.raw_progress()).clamp(0.0, 1.0)
            } else {
                0.0
            };
            if bracket_env > 0.02 && ss < 0.25 {
                let inset = (6.0 + (1.0 - bracket_env) * 14.0) * dp;
                let arm = (22.0 * dp).round();
                let bw = (2.5 * dp).max(1.5);
                let col = alpha_scale(
                    if rot_active {
                        ibm::CYAN_40
                    } else {
                        pal.interactive
                    },
                    bracket_env * 0.85,
                );
                let x0 = vp.x + inset;
                let y0 = vp.y + inset;
                let x1 = vp.x + vp.w - inset;
                let y1 = vp.y + vp.h - inset;
                // Top-left
                dl.fill_rect(Rect::new(x0, y0, arm, bw), col);
                dl.fill_rect(Rect::new(x0, y0, bw, arm), col);
                // Top-right
                dl.fill_rect(Rect::new(x1 - arm, y0, arm, bw), col);
                dl.fill_rect(Rect::new(x1 - bw, y0, bw, arm), col);
                // Bottom-left
                dl.fill_rect(Rect::new(x0, y1 - bw, arm, bw), col);
                dl.fill_rect(Rect::new(x0, y1 - arm, bw, arm), col);
                // Bottom-right
                dl.fill_rect(Rect::new(x1 - arm, y1 - bw, arm, bw), col);
                dl.fill_rect(Rect::new(x1 - bw, y1 - arm, bw, arm), col);
            }

            // 1c. Subtle IBM Carbon banner when Hardware Key Navigation mode is active
            if app.sidenav.key_nav_active && ss < 0.25 {
                let bh = (26.0 * dp).round();
                let banner = Rect::new(
                    m.content_viewport.x,
                    m.content_viewport.y,
                    m.content_viewport.w,
                    bh,
                );
                dl.fill_rect(banner, pal.interactive.with_alpha(230));
                let bsz = (10.5 * dp).round();
                let fit = truncate_to_width(
                    app.strings().key_nav_banner,
                    FontFace::PlexMonoRegular,
                    bsz,
                    (banner.w - 24.0 * dp).max(80.0),
                );
                let bw = measure_text(&fit, FontFace::PlexMonoRegular, bsz);
                dl.draw_text(
                    &fit,
                    banner.x + ((banner.w - bw) * 0.5).round(),
                    banner.y + ((bh - bsz * 1.25) * 0.5).round(),
                    FontFace::PlexMonoRegular,
                    bsz,
                    pal.text_on_color,
                );
            }

            // 2. Crisp Carbon scrollbar indicator when scrollable
            if max_scroll > 4.0 && ss < 0.2 {
                let sb_w = (3.0 * dp).max(2.0);
                let track_h = m.content_viewport.h - 16.0 * dp;
                let thumb_h =
                    (track_h * (m.content_viewport.h / content_total_h)).clamp(28.0 * dp, track_h);
                let ratio = (app.scroll.offset / max_scroll).clamp(0.0, 1.0);
                let thumb_y = m.content_viewport.y + 8.0 * dp + (track_h - thumb_h) * ratio;
                dl.fill_rect(
                    Rect::new(
                        m.content_viewport.x + m.content_viewport.w - sb_w - 2.0 * dp,
                        thumb_y,
                        sb_w,
                        thumb_h,
                    ),
                    alpha_scale(pal.border_strong, 1.0 - ss * 5.0),
                );
            }

            // 3. IBM Carbon UI Shell Navigation (glides smoothly off-screen during Screensaver,
            //    and receives subtle counter-recoil / elastic pulse during UI transitions!)
            if ss < 0.01 {
                let s_tx = tf.shell_dx_dp * dp + rot_dx * 0.65;
                let s_ty = tf.shell_dy_dp * dp + rot_dy * 0.5;
                let s_scale = tf.shell_scale * scale_kick * shell_pulse * (1.0 - rot_rem * 0.06);
                dl.set_transform(
                    s_tx,
                    s_ty,
                    s_scale,
                    m.width as f32 * 0.5,
                    m.height as f32 * 0.5,
                    rot_alpha,
                );
            }
            if !app.kiosk_mode {
                render_navigation(dl, app, pal, ss, &mut hits);
            }

            // 4. IBM Carbon UI Shell Top Header + Permanent Non-Spoofable Trust Bar
            render_top_shell(dl, app, pal, ss, &mut hits);
            dl.reset_transform();
            render_trust_bar(dl, app, pal);

            // 5. Playful IBM geometric touch feedback pulses
            draw_touch_pulses(dl, app, dp);
        }

        // Foreground HUD once UI has playfully parted out of the way
        if ss > 0.55 {
            let hud_k = ((ss - 0.55) / 0.45).clamp(0.0, 1.0);
            if app.kinetic.showcase_fullscreen {
                render_showcase_hud(dl, app, pal, hud_k, &mut hits);
            } else if app.screensaver_active {
                render_screensaver_signature(dl, app, pal, hud_k);
            }
        }
    }

    // 6. Playful IBM Splashscreen overlay (full screen or dissolving Expressive exit curtain)
    if app.splash.active {
        render_splash_overlay(dl, app, pal);
    }

    // 7. IBM Carbon Exit Confirmation Modal ("Sicher ist Sicher")
    if app.exit_confirm_anim.value() > 0.01 {
        render_exit_confirm_modal(dl, app, pal, &mut hits);
    }

    // 7a. IBM Carbon "USE AURA SU MANAGER?" Modal (shown when opening Root tab under another root app)
    if app.su_manager_modal_anim.value() > 0.01 {
        render_su_manager_modal(dl, app, pal, &mut hits);
    }

    // 7b. IBM Carbon Root / Rollback Confirmation Modal
    if app.root_confirm_anim.value() > 0.01 {
        render_root_confirm_modal(dl, app, pal, &mut hits);
    }

    // 7b-2. Physical evdev Hardware-Gate Modal for ROLE_FULL_ROOT Grants
    if app.grants_ui.pending_hw_gate.is_some() {
        crate::renderer_root_su::render_hw_gate_modal(dl, app, pal, &mut hits);
    }
    if app.su_prompt_ui.active_prompt.is_some() {
        crate::renderer_su_prompt::render_su_prompt_modal(dl, app, pal, &mut hits);
    }

    // 7c. Cancelable 3-Step First-Run Onboarding Overlay
    if app.onboarding.anim.value() > 0.01 {
        render_onboarding_modal(dl, app, pal, &mut hits);
    }

    // 7d. Global IBM Carbon Command Palette (`⌘K`)
    if app.command_palette.anim.value() > 0.01 {
        render_command_palette_modal(dl, app, pal, &mut hits);
    }

    // 7e. Post-OTA Restart / Reboot / Recovery Confirmation Modal
    if app.post_ota_modal_anim.value() > 0.01 {
        render_post_ota_modal(dl, app, pal, &mut hits);
    }

    // 7f. Built-in IBM Carbon v11 On-Screen Keyboard (Vault, Command Palette, Terminal)
    if app.osk.is_visible() {
        crate::osk::render_osk_overlay(dl, app, pal, &mut hits);
    }

    // 8. IBM Carbon Live Volume HUD overlay (appears smoothly on Volume Up/Down in Android & Recovery)
    if app.volume_hud_anim.value() > 0.01 {
        render_volume_hud(dl, app, pal);
    }

    // 8b. Controlled Carbon Gray 100 (#161616) Kinetic Curtain Micro-Dip handover overlay
    let dip_alpha = app.kinetic_curtain.micro_dip_alpha();
    if dip_alpha > 0.01 {
        let full = Rect::new(0.0, 0.0, m.width as f32, m.height as f32);
        dl.fill_rect(full, alpha_scale(ibm::GRAY_100, dip_alpha));
        if let Some(cp) = &app.kinetic_curtain.checkpoint {
            let dp = m.dp;
            let phase_lbl = match app.kinetic_curtain.phase {
                KineticCurtainPhase::MicroDip {
                    elapsed_ms,
                    duration_ms,
                } => format!(
                    "KINETIC CURTAIN · {} · {}MS/{}MS",
                    cp.target_tier.trust_mode().label(),
                    elapsed_ms,
                    duration_ms
                ),
                KineticCurtainPhase::Handover { target } => {
                    format!("HANDOVER ATOMIC · {}", target.trust_mode().label())
                }
                _ => format!("RESUMING · {}", cp.target_tier.trust_mode().label()),
            };
            let sz = (12.0 * dp).round();
            let pw = measure_text(&phase_lbl, FontFace::PlexMonoRegular, sz);
            dl.draw_text(
                &phase_lbl,
                ((m.width as f32 - pw) * 0.5).round(),
                (m.height as f32 * 0.5 - 12.0 * dp).round(),
                FontFace::PlexMonoRegular,
                sz,
                alpha_scale(ibm::BLUE_40, dip_alpha),
            );
            let meta_lbl = format!(
                "CH {:02} @ {}MS · NONCE #{}",
                cp.chapter_id, cp.t_phase_ms, cp.nonce
            );
            let msz = (11.0 * dp).round();
            let mw = measure_text(&meta_lbl, FontFace::PlexMonoRegular, msz);
            dl.draw_text(
                &meta_lbl,
                ((m.width as f32 - mw) * 0.5).round(),
                (m.height as f32 * 0.5 + 12.0 * dp).round(),
                FontFace::PlexMonoRegular,
                msz,
                alpha_scale(ibm::GRAY_30, dip_alpha),
            );
        }
        // Keep Trust Bar visible above the curtain so state remains non-spoofable even during handover.
        render_trust_bar(dl, app, pal);
    }

    // 9. Native Screenshot subtle Carbon capture flash
    let sf = app.screenshot_flash.value();
    if sf > 0.01 {
        dl.fill_rect(
            Rect::new(0.0, 0.0, m.width as f32, m.height as f32),
            ibm::WHITE.with_alpha((sf * 135.0).round().clamp(0.0, 255.0) as u8),
        );
    }

    (hits, max_scroll)
}

#[inline]
pub(crate) fn alpha_scale(c: Rgba, k: f32) -> Rgba {
    let a = ((c.a as f32) * k.clamp(0.0, 1.0)).round().clamp(0.0, 255.0) as u8;
    c.with_alpha(a)
}

/// Symmetric, pop-free IBM outward-parting curve (`(slide_frac, alpha_mul)`).
/// Every staggered row completes its exit cleanly by `ss = 0.92`, so going OUT into
/// Screensaver is 100% mirror-smooth compared to flying BACK IN!
#[inline]
fn part_curve(ss: f32, row: usize) -> (f32, f32) {
    if ss <= 0.001 {
        return (0.0, 1.0);
    }
    let delay = (row.min(5) as f32) * 0.030;
    let local = ((ss - delay) / 0.76).clamp(0.0, 1.0);
    let slide = IbmCurve::ExpressiveStandard.sample(local);
    let fade = (1.0 - local * 1.12).clamp(0.0, 1.0);
    (slide, fade)
}

#[inline]
fn card_surface(pal: Palette, app: &AuraApp) -> Rgba {
    if app.kinetic.enabled {
        let a = if app.theme.is_dark() { 222 } else { 232 };
        pal.layer_01.with_alpha(a)
    } else {
        pal.layer_01
    }
}

/// IBM Carbon Danger Confirmation Modal for exiting AURA safely ("Sicher ist Sicher").
fn render_exit_confirm_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.exit_confirm_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let interactive = app.exit_confirm_open && !app.screensaver_active && ss < 0.25;
    if interactive {
        // Block background taps while modal is active
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    // Translucent dark Carbon modal scrim
    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let install_busy = app
        .installer
        .as_ref()
        .is_some_and(|i| i.step == InstallerStep::Executing);
    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = if install_busy {
        (246.0 * dp).round()
    } else {
        (216.0 * dp).round()
    };
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    // Crisp 3dp IBM Red 60 danger rail along top edge
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(ibm::RED_60, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Exit,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(ibm::RED_50, k),
    );
    dl.draw_text(
        "CONFIRM EXIT",
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(ibm::RED_50, k),
    );

    dl.draw_text(
        &truncate_to_width(
            s.exit_modal_title,
            FontFace::PlexSansLight,
            (22.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (22.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    let next_y = draw_text_wrapped_dl(
        dl,
        s.exit_modal_body,
        card.x + pad,
        card.y + 88.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(3),
    );

    if install_busy {
        dl.draw_text(
            "Warning: an installer session is currently running.",
            card.x + pad,
            next_y + 6.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.support_warning, k),
        );
    }

    // Authentic IBM Carbon Modal flush 50/50 footer buttons
    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelExit,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.confirm_exit,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, k),
            alpha_scale(ibm::RED_50, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmExit,
        );
    } else {
        dl.fill_rect(cancel_rect, alpha_scale(pal.button_secondary, k));
        dl.fill_rect(confirm_rect, alpha_scale(pal.button_danger, k));
    }
}

fn render_post_ota_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let s = app.strings();
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let ss = app.screensaver_choreo.value();
    let ss_alpha = (1.0 - ss * 1.15).clamp(0.0, 1.0);
    let k = app.post_ota_modal_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let interactive = app.post_ota_prompt.open && !app.screensaver_active && ss < 0.25;
    if interactive {
        hits.push((Rect::new(0.0, 0.0, w, h), UiAction::PostOtaDismiss));
    }
    let scrim = Rgba::from_rgba(22, 22, 22, (0.68 * k * 255.0).round() as u8);
    dl.fill_rect(Rect::new(0.0, 0.0, w, h), scrim);

    let modal_w = (w - 32.0 * dp).min(460.0 * dp);
    let modal_h = (340.0 * dp).round();
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);
    dl.fill_rect(card, alpha_scale(pal.layer_01, k));
    dl.stroke_rect(card, 1.0, alpha_scale(pal.border_strong, k));

    let (accent, status_text) = match app.post_ota_prompt.boot_status {
        crate::app::PostOtaBootStatus::Unchanged => {
            (pal.support_success, s.post_ota_boot_unchanged)
        }
        crate::app::PostOtaBootStatus::RepatchedNeedsReboot => {
            (pal.support_warning, s.post_ota_boot_repatched)
        }
        crate::app::PostOtaBootStatus::PendingRecoveryOrManual => {
            (pal.support_info, s.post_ota_boot_pending)
        }
    };
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (4.0 * dp).round()),
        alpha_scale(accent, k),
    );

    let pad = (18.0 * dp).round();
    let cw = card.w - pad * 2.0;
    let mut ty = card.y + pad;

    dl.draw_text(
        &format!("AURA {}", app.post_ota_prompt.version),
        card.x + pad,
        ty,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        alpha_scale(accent, k),
    );
    ty += 20.0 * dp;

    dl.draw_text(
        s.post_ota_title,
        card.x + pad,
        ty,
        FontFace::PlexSansMedium,
        (19.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );
    ty += 30.0 * dp;

    let ok_line = truncate_to_width(
        s.post_ota_userspace_ok,
        FontFace::PlexSansRegular,
        (12.0 * dp).round(),
        cw,
    );
    dl.draw_text(
        &ok_line,
        card.x + pad,
        ty,
        FontFace::PlexSansRegular,
        (12.0 * dp).round(),
        alpha_scale(pal.text_secondary, k),
    );
    ty += 24.0 * dp;

    let st_line = truncate_to_width(
        status_text,
        FontFace::PlexSansMedium,
        (12.0 * dp).round(),
        cw,
    );
    dl.draw_text(
        &st_line,
        card.x + pad,
        ty,
        FontFace::PlexSansMedium,
        (12.0 * dp).round(),
        alpha_scale(accent, k),
    );
    ty += 22.0 * dp;

    if !app.post_ota_prompt.boot_detail.is_empty() {
        let det_line = truncate_to_width(
            &app.post_ota_prompt.boot_detail,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            cw,
        );
        dl.draw_text(
            &det_line,
            card.x + pad,
            ty,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_helper, k),
        );
    }

    let btn_h = (46.0 * dp).round();
    let half_w = (card.w * 0.5).floor();
    let row2_y = card.y + card.h - btn_h;
    let row1_y = row2_y - btn_h;
    let modal_clip = (0.0, h);

    let r_restart = Rect::new(card.x, row1_y, half_w, btn_h);
    let r_reboot = Rect::new(card.x + half_w, row1_y, card.w - half_w, btn_h);
    let r_recovery = Rect::new(card.x, row2_y, half_w, btn_h);
    let r_later = Rect::new(card.x + half_w, row2_y, card.w - half_w, btn_h);

    let (reboot_bg, restart_bg) = if app.post_ota_prompt.reboot_recommended {
        (pal.interactive, pal.button_secondary)
    } else {
        (pal.button_secondary, pal.interactive)
    };

    if interactive {
        draw_carbon_button(
            dl,
            app,
            r_restart,
            s.post_ota_restart_ui_btn,
            CarbonIcon::Rotate,
            alpha_scale(restart_bg, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::PostOtaRestartUi,
        );
        draw_carbon_button(
            dl,
            app,
            r_reboot,
            s.post_ota_reboot_system_btn,
            CarbonIcon::Power,
            alpha_scale(reboot_bg, k),
            alpha_scale(ibm::BLUE_50, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::PostOtaRebootSystem,
        );
        draw_carbon_button(
            dl,
            app,
            r_recovery,
            s.post_ota_reboot_recovery_btn,
            CarbonIcon::Terminal,
            alpha_scale(pal.layer_02, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_primary, k),
            dp,
            modal_clip,
            hits,
            UiAction::PostOtaRebootRecovery,
        );
        draw_carbon_button(
            dl,
            app,
            r_later,
            s.post_ota_later_btn,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.layer_selected, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_primary, k),
            dp,
            modal_clip,
            hits,
            UiAction::PostOtaDismiss,
        );
    } else {
        dl.fill_rect(r_restart, alpha_scale(restart_bg, k));
        dl.fill_rect(r_reboot, alpha_scale(reboot_bg, k));
        dl.fill_rect(r_recovery, alpha_scale(pal.layer_02, k));
        dl.fill_rect(r_later, alpha_scale(pal.layer_selected, k));
    }
}

/// Architectural IBM Carbon Live Volume HUD overlay (respects dynamic 15/25/100 volume steps).
fn render_volume_hud(dl: &mut DisplayList, app: &AuraApp, pal: Palette) {
    let k = app.volume_hud_anim.value().clamp(0.0, 1.0);
    if k <= 0.01 {
        return;
    }
    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let hud_w = (w - 32.0 * dp).min(340.0 * dp);
    let hud_h = (60.0 * dp).round();
    let hud_x = ((w - hud_w) * 0.5).round();
    let base_y = m.top_bar.h + (14.0 * dp).round();
    let hud_y = base_y - (1.0 - k) * (26.0 * dp);
    let rect = Rect::new(hud_x, hud_y, hud_w, hud_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90.with_alpha(242)
    } else {
        ibm::WHITE.with_alpha(245)
    };
    dl.fill_rect(rect, alpha_scale(bg, k));
    dl.stroke_rect(
        rect,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.85),
    );
    let accent = if app.volume_current == 0 {
        pal.text_helper
    } else {
        pal.interactive
    };
    dl.fill_rect(
        Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
        alpha_scale(accent, k),
    );

    let lsz = (11.5 * dp).round();
    let pad_x = 16.0 * dp;
    let title = if app.volume_current == 0 {
        "AUDIO · MUTED"
    } else {
        "MEDIA VOLUME"
    };
    dl.draw_text(
        title,
        rect.x + pad_x,
        rect.y + 12.0 * dp,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.text_secondary, k),
    );

    let val_str = format!("{} / {}", app.volume_current, app.volume_max);
    let vw = measure_text(&val_str, FontFace::PlexMonoRegular, lsz);
    dl.draw_text(
        &val_str,
        rect.x + rect.w - pad_x - vw,
        rect.y + 12.0 * dp,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(pal.text_primary, k),
    );

    let track_h = (6.0 * dp).round().max(4.0);
    let track = Rect::new(
        rect.x + pad_x,
        rect.y + 38.0 * dp,
        rect.w - pad_x * 2.0,
        track_h,
    );
    dl.fill_rect(track, alpha_scale(pal.layer_02, k));
    let ratio = if app.volume_max > 0 {
        (app.volume_current as f32 / app.volume_max as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    if ratio > 0.001 {
        dl.fill_rect(
            Rect::new(track.x, track.y, track.w * ratio, track.h),
            alpha_scale(accent, k),
        );
    }
}

/// Strictly monochrome (Black/White) OLED burn-in-safe caption + optional unified Desk HUD
/// rendered over the IBM Kinetic Screensaver canvas.
fn render_screensaver_signature(dl: &mut DisplayList, app: &AuraApp, _pal: Palette, hud_k: f32) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let t = app.kinetic.time as f32;
    let rise = (1.0 - hud_k) * (24.0 * dp);
    let breathe = 0.42 + 0.24 * (t * 0.9).sin().abs();

    // Gentle OLED burn-in protection: 60s pixel shift + very slow low-amplitude horizontal drift
    let (px, py) = crate::desk_instrument::compute_pixel_shift(
        app.desk.elapsed_secs.max(app.kinetic.time as u64),
    );
    let shift_x = px as f32 * dp + (t * 0.08).sin() * (8.0 * dp);
    let shift_y = py as f32 * dp;

    let fg = if app.theme.is_dark() {
        ibm::WHITE
    } else {
        ibm::GRAY_100
    };
    let fg_dim = if app.theme.is_dark() {
        ibm::GRAY_30
    } else {
        ibm::GRAY_70
    };
    let card_bg = if app.theme.is_dark() {
        Rgba::from_rgba(12, 12, 12, 184)
    } else {
        Rgba::from_rgba(244, 244, 244, 200)
    };
    let border = if app.theme.is_dark() {
        ibm::GRAY_70
    } else {
        ibm::GRAY_30
    };

    // Unified Desk Instrument HUD overlaid cleanly when enabled in Screensaver style
    let state = &app.desk;
    let latest = state.buffer.latest();
    match app.screensaver_style {
        crate::desk_instrument::ScreensaverStyle::MinimalClockWatt => {
            let cy = (h * 0.36).round() + shift_y;
            let csz = (78.0 * dp).round();
            let cw = measure_text(&state.clock_hhmm, FontFace::PlexMonoRegular, csz);
            dl.draw_text(
                &state.clock_hhmm,
                (w - cw) * 0.5 + shift_x * 0.5,
                cy,
                FontFace::PlexMonoRegular,
                csz,
                alpha_scale(fg, hud_k * 0.94),
            );
            if !state.clock_date.is_empty() {
                let dsz = (14.0 * dp).round();
                let dw = measure_text(&state.clock_date, FontFace::PlexSansRegular, dsz);
                dl.draw_text(
                    &state.clock_date,
                    (w - dw) * 0.5 + shift_x * 0.5,
                    cy + 88.0 * dp,
                    FontFace::PlexSansRegular,
                    dsz,
                    alpha_scale(fg_dim, hud_k * 0.85),
                );
            }
            let watt_line = format!(
                "{}  ·  {}%  ·  {:.1}°C / {:.1}°C",
                crate::desk_instrument::format_watt_status(&latest),
                latest.battery_pct,
                latest.batt_temp_c,
                latest.soc_temp_c
            );
            let wsz = (12.5 * dp).round();
            let ww = measure_text(&watt_line, FontFace::PlexMonoRegular, wsz);
            dl.draw_text(
                &truncate_to_width(&watt_line, FontFace::PlexMonoRegular, wsz, w - 40.0 * dp),
                (w - ww.min(w - 40.0 * dp)) * 0.5 + shift_x * 0.5,
                cy + 118.0 * dp,
                FontFace::PlexMonoRegular,
                wsz,
                alpha_scale(fg, hud_k * 0.82),
            );
        }
        crate::desk_instrument::ScreensaverStyle::DeskTelemetryHud => {
            let hw = (w - 36.0 * dp).clamp(240.0, 420.0 * dp);
            let hx = ((w - hw) * 0.5).round() + shift_x * 0.45;
            let hy = (h * 0.14).round() + shift_y;
            let hero_h = (118.0 * dp).round();
            let hero = Rect::new(hx, hy, hw, hero_h);
            dl.fill_rect(hero, alpha_scale(card_bg, hud_k));
            dl.stroke_rect(hero, 1.0, alpha_scale(border, hud_k * 0.75));
            dl.fill_rect(
                Rect::new(hero.x, hero.y, (3.0 * dp).round(), hero.h),
                alpha_scale(ibm::BLUE_50, hud_k),
            );
            dl.draw_text(
                &state.clock_hhmm,
                hero.x + 18.0 * dp,
                hero.y + 14.0 * dp,
                FontFace::PlexMonoRegular,
                (48.0 * dp).round(),
                alpha_scale(fg, hud_k * 0.96),
            );
            if !state.clock_date.is_empty() {
                dl.draw_text(
                    &state.clock_date,
                    hero.x + 20.0 * dp,
                    hero.y + 68.0 * dp,
                    FontFace::PlexSansRegular,
                    (11.5 * dp).round(),
                    alpha_scale(fg_dim, hud_k * 0.85),
                );
            }
            let watt_txt = crate::desk_instrument::format_watt_status(&latest);
            let ww = measure_text(&watt_txt, FontFace::PlexMonoRegular, (13.0 * dp).round());
            dl.draw_text(
                &watt_txt,
                hero.x + hero.w - ww - 16.0 * dp,
                hero.y + 22.0 * dp,
                FontFace::PlexMonoRegular,
                (13.0 * dp).round(),
                alpha_scale(
                    if latest.charging { ibm::GREEN_40 } else { fg },
                    hud_k * 0.95,
                ),
            );
            let batt_txt = format!("{}% · {:.2}V", latest.battery_pct, latest.voltage_v);
            let bw = measure_text(&batt_txt, FontFace::PlexMonoRegular, (10.5 * dp).round());
            dl.draw_text(
                &batt_txt,
                hero.x + hero.w - bw - 16.0 * dp,
                hero.y + 44.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(fg_dim, hud_k * 0.85),
            );
            let meta = format!(
                "Batt {:.1}°C · SoC {:.1}°C · ↓{} · ↑{}",
                latest.batt_temp_c,
                latest.soc_temp_c,
                crate::desk_instrument::format_net_rate(latest.net_down_kbps),
                crate::desk_instrument::format_net_rate(latest.net_up_kbps)
            );
            dl.draw_text(
                &truncate_to_width(
                    &meta,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    hw - 36.0 * dp,
                ),
                hero.x + 18.0 * dp,
                hero.y + 92.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(fg_dim, hud_k * 0.85),
            );

            // Compact dual live oscilloscopes with Y-axis scales
            let cpu_s = state.buffer.cpu_series();
            let watt_s = state.buffer.watt_series();
            let watt_max = crate::desk_instrument::compute_watt_scale_max(&watt_s);
            let scope_defs = [
                (
                    "CPU %",
                    &cpu_s,
                    100.0f32,
                    "%",
                    format!("{:.1}%", latest.cpu_pct),
                    ibm::BLUE_40,
                ),
                (
                    "POWER W",
                    &watt_s,
                    watt_max,
                    "W",
                    format!("{:.1}W", latest.watts),
                    ibm::GREEN_40,
                ),
            ];
            let mut sy = hy + hero_h + 10.0 * dp;
            for (lbl, series, max_v, unit, readout, color) in scope_defs {
                let sh = (86.0 * dp).round();
                let r = Rect::new(hx, sy, hw, sh);
                dl.fill_rect(r, alpha_scale(card_bg, hud_k));
                dl.stroke_rect(r, 1.0, alpha_scale(border, hud_k * 0.70));
                dl.draw_text(
                    lbl,
                    r.x + 12.0 * dp,
                    r.y + 8.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(fg_dim, hud_k * 0.88),
                );
                let rw = measure_text(&readout, FontFace::PlexMonoRegular, (9.5 * dp).round());
                dl.draw_text(
                    &readout,
                    r.x + r.w - rw - 12.0 * dp,
                    r.y + 8.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(color, hud_k * 0.95),
                );
                let gutter = (38.0 * dp).round();
                let gx = r.x + 10.0 * dp + gutter;
                let gy = r.y + 26.0 * dp;
                let gw = (r.w - gutter - 22.0 * dp).max(40.0);
                let gh = r.h - 36.0 * dp;
                let ticks = [max_v, max_v * 0.5, 0.0];
                for (step, tv) in ticks.iter().enumerate() {
                    let ly = gy + (gh * step as f32 / 2.0);
                    let tl = if unit == "%" {
                        format!("{:.0}%", tv)
                    } else if (*tv - tv.round()).abs() < 0.05 {
                        format!("{:.0}W", tv)
                    } else {
                        format!("{:.1}W", tv)
                    };
                    let tw = measure_text(&tl, FontFace::PlexMonoRegular, (8.5 * dp).round());
                    dl.draw_text(
                        &tl,
                        gx - tw - 6.0 * dp,
                        ly - 4.5 * dp,
                        FontFace::PlexMonoRegular,
                        (8.5 * dp).round(),
                        alpha_scale(fg_dim, hud_k * 0.72),
                    );
                    dl.stroke_line(gx, ly, gx + gw, ly, 1.0, alpha_scale(border, hud_k * 0.40));
                }
                if series.len() >= 2 {
                    let pts: Vec<(f32, f32)> = series
                        .iter()
                        .enumerate()
                        .map(|(i, v)| {
                            let px = gx + gw * (i as f32 / (series.len() - 1) as f32);
                            let norm = (*v / max_v).clamp(0.0, 1.0);
                            (px, gy + gh * (1.0 - norm))
                        })
                        .collect();
                    dl.stroke_polyline(&pts, false, (2.0 * dp).max(1.0), alpha_scale(color, hud_k));
                    if let Some(&(lx, ly)) = pts.last() {
                        dl.fill_circle(lx, ly, (2.8 * dp).max(2.0), alpha_scale(color, hud_k));
                    }
                }
                sy += sh + 8.0 * dp;
            }
        }
        crate::desk_instrument::ScreensaverStyle::KineticArtOnly => {}
    }

    let ch_lbl = format!("AURA · {}", app.kinetic.current_chapter_name());
    let lsz = (11.5 * dp).round();
    let cw = measure_text(&ch_lbl, FontFace::PlexMonoRegular, lsz);
    dl.draw_text(
        &ch_lbl,
        (w - cw) * 0.5 + shift_x,
        h - (60.0 * dp) + rise + shift_y,
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(fg, hud_k * breathe),
    );

    let rule_w = (24.0 * dp).round();
    dl.fill_rect(
        Rect::new(
            (w - rule_w) * 0.5 + shift_x,
            h - (42.0 * dp) + rise + shift_y,
            rule_w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(fg_dim, hud_k * breathe * 0.65),
    );
}

/// Minimal monochrome Black/White OLED burn-in-safe HUD pills for Fullscreen Showcase mode.
fn render_showcase_hud(
    dl: &mut DisplayList,
    app: &AuraApp,
    _pal: Palette,
    hud_k: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let s = app.strings();
    let pad = (16.0 * dp).round();
    let hud_h = (44.0 * dp).round();
    let slide = (1.0 - hud_k) * (hud_h + pad * 2.0);
    let (px, py) = crate::desk_instrument::compute_pixel_shift(app.kinetic.time as u64);
    let shift_x = px as f32 * dp * 0.5;
    let shift_y = py as f32 * dp * 0.5;
    let hud_y = h - pad - hud_h + slide + shift_y;

    let is_dark = app.theme.is_dark();
    let hud_bg = if is_dark {
        alpha_scale(ibm::GRAY_100.with_alpha(204), hud_k)
    } else {
        alpha_scale(ibm::WHITE.with_alpha(214), hud_k)
    };
    let mono_fg = if is_dark { ibm::WHITE } else { ibm::GRAY_100 };
    let mono_border = if is_dark { ibm::GRAY_70 } else { ibm::GRAY_30 };
    let inv_bg = if is_dark { ibm::GRAY_20 } else { ibm::GRAY_100 };
    let inv_bg_hover = if is_dark { ibm::WHITE } else { ibm::GRAY_90 };
    let inv_fg = if is_dark { ibm::GRAY_100 } else { ibm::WHITE };

    // Bottom-left: Live Chapter pill (tap to skip immediately to next IBM generative chapter)
    let ch_lbl = format!("IBM · {}", app.kinetic.current_chapter_name());
    let lsz = (11.5 * dp).round();
    let ch_w = (measure_text(&ch_lbl, FontFace::PlexMonoRegular, lsz) + 28.0 * dp).min(w * 0.56);
    let ch_rect = Rect::new(pad + shift_x, hud_y, ch_w, hud_h);
    dl.fill_rect(ch_rect, hud_bg);
    dl.stroke_rect(
        ch_rect,
        (1.0 * dp).max(1.0),
        alpha_scale(mono_border, hud_k),
    );
    dl.fill_rect(
        Rect::new(ch_rect.x, ch_rect.y, (3.0 * dp).round(), ch_rect.h),
        alpha_scale(mono_fg, hud_k * 0.72),
    );
    dl.draw_text(
        &truncate_to_width(&ch_lbl, FontFace::PlexMonoRegular, lsz, ch_w - 22.0 * dp),
        ch_rect.x + 14.0 * dp,
        ch_rect.y + ((ch_rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexMonoRegular,
        lsz,
        alpha_scale(mono_fg, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((ch_rect, UiAction::NextKineticChapter));
    }

    // Bottom-right: Return to AURA UI button (strictly monochrome inverted pill)
    let ret_sz = (12.5 * dp).round();
    let ret_w = (measure_text(s.showcase_return, FontFace::PlexSansMedium, ret_sz) + 44.0 * dp)
        .min(w * 0.42);
    let ret_rect = Rect::new(w - pad - ret_w + shift_x, hud_y, ret_w, hud_h);
    let pressed = app.pressed_action.as_ref() == Some(&UiAction::ToggleShowcase);
    dl.fill_rect(
        ret_rect,
        alpha_scale(if pressed { inv_bg_hover } else { inv_bg }, hud_k),
    );
    dl.draw_text(
        &truncate_to_width(
            s.showcase_return,
            FontFace::PlexSansMedium,
            ret_sz,
            ret_w - 38.0 * dp,
        ),
        ret_rect.x + 12.0 * dp,
        ret_rect.y + ((ret_rect.h - ret_sz * 1.25) * 0.5).round(),
        FontFace::PlexSansMedium,
        ret_sz,
        alpha_scale(inv_fg, hud_k),
    );
    let isz = (16.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::ArrowRight,
        ret_rect.x + ret_rect.w - isz - 10.0 * dp,
        ret_rect.y + ((ret_rect.h - isz) * 0.5).round(),
        isz,
        alpha_scale(inv_fg, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((ret_rect, UiAction::ToggleShowcase));
    }

    // Top-right minimal monochrome IBM Theme cycle button
    let t_sz = (42.0 * dp).round();
    let t_rect = Rect::new(w - pad - t_sz + shift_x, pad - slide + shift_y, t_sz, t_sz);
    dl.fill_rect(t_rect, hud_bg);
    dl.stroke_rect(t_rect, (1.0 * dp).max(1.0), alpha_scale(mono_border, hud_k));
    let t_isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Contrast,
        t_rect.x + ((t_rect.w - t_isz) * 0.5).round(),
        t_rect.y + ((t_rect.h - t_isz) * 0.5).round(),
        t_isz,
        alpha_scale(mono_fg, hud_k),
    );
    if hud_k > 0.5 {
        hits.push((t_rect, UiAction::CycleTheme));
    }
}

/// Playful IBM Design Language Splashscreen:
/// - Architectural 2x Grid hairlines + animated IBM color accent blocks
/// - Paul Rand-inspired 8-Bar kinetic IBM emblem sweeping in staggered cascade
/// - Monumental `A U R A` IBM Plex typography rising letter-by-letter
/// - Gliding IBM Blue 60 rule line + Cyan 40 spark square + live device signature
fn render_splash_overlay(dl: &mut DisplayList, app: &AuraApp, pal: Palette) {
    let m = app.metrics;
    let w = m.width as f32;
    let h = m.height as f32;
    let dp = m.dp;
    let intro_t = app.splash.intro_t();
    let exit_t = app.splash.exit_t();
    let master_a = (1.0 - exit_t).clamp(0.0, 1.0);
    if master_a <= 0.005 {
        return;
    }

    let lift_y = -exit_t * (38.0 * dp);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_100
    } else {
        pal.background
    };
    dl.fill_rect(Rect::new(0.0, 0.0, w, h), alpha_scale(bg, master_a));

    // 1. Subtle architectural IBM 2x Grid background hairlines
    let grid_k = IbmCurve::ExpressiveEntrance.sample((intro_t / 0.45).clamp(0.0, 1.0)) * master_a;
    let grid_col = if app.theme.is_dark() {
        alpha_scale(ibm::GRAY_80, grid_k * 0.42)
    } else {
        alpha_scale(ibm::GRAY_20, grid_k * 0.7)
    };
    let step = (64.0 * dp).round().max(32.0);
    let mut gx = step;
    while gx < w {
        dl.fill_rect(Rect::new(gx, 0.0, (1.0 * dp).max(1.0), h), grid_col);
        gx += step;
    }
    let mut gy = step;
    while gy < h {
        dl.fill_rect(
            Rect::new(0.0, gy + lift_y * 0.25, w, (1.0 * dp).max(1.0)),
            grid_col,
        );
        gy += step;
    }

    // 2. Playful geometric IBM color accent blocks sliding into architectural corners
    let blk_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.06) / 0.48).clamp(0.0, 1.0));
    let u = (16.0 * dp).round();
    let top_blocks = [
        (0.0, 0.0, u * 4.0, u * 0.5, ibm::BLUE_60),
        (u * 4.0, 0.0, u * 2.0, u * 0.5, ibm::CYAN_40),
        (u * 6.0, 0.0, u * 1.0, u * 0.5, ibm::TEAL_40),
    ];
    for (bx, by, bw, bh, col) in top_blocks {
        let slide = (1.0 - blk_t) * (-u * 3.0);
        dl.fill_rect(
            Rect::new(bx + slide, by + lift_y, bw, bh),
            alpha_scale(col, master_a * blk_t),
        );
    }
    let br_slide = (1.0 - blk_t) * (u * 3.0);
    dl.fill_rect(
        Rect::new(w - u * 3.0 + br_slide, u * 2.0 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::BLUE_60, master_a * blk_t * 0.9),
    );
    dl.fill_rect(
        Rect::new(w - u * 1.5 + br_slide, u * 3.5 + lift_y, u * 1.5, u * 1.5),
        alpha_scale(ibm::PURPLE_50, master_a * blk_t * 0.75),
    );

    // Center hero stage + subtle orbiting IBM hairline halo behind emblem
    let cx = w * 0.5;
    let cy = h * 0.45 + lift_y;
    let halo_r = (118.0 * dp) * (0.85 + 0.15 * blk_t);
    dl.stroke_arc(
        cx,
        cy - 18.0 * dp,
        halo_r,
        -90.0 + intro_t * 140.0,
        210.0 * blk_t,
        (1.25 * dp).max(1.0),
        alpha_scale(ibm::BLUE_60, master_a * blk_t * 0.35),
    );

    // 3. Playful Paul Rand-inspired IBM 8-Bar kinetic emblem
    let emblem_w = (128.0 * dp).round();
    let bar_h = (5.0 * dp).round().max(3.0);
    let bar_gap = (4.0 * dp).round().max(2.0);
    let emblem_h = 8.0 * bar_h + 7.0 * bar_gap;
    let emblem_y = cy - emblem_h - (44.0 * dp);

    let bars: [(f32, Rgba); 8] = [
        (0.24, ibm::CYAN_40),
        (0.38, ibm::BLUE_40),
        (0.52, ibm::BLUE_50),
        (0.66, ibm::BLUE_60),
        (0.80, ibm::BLUE_60),
        (0.92, ibm::BLUE_50),
        (1.00, ibm::TEAL_40),
        (1.00, ibm::BLUE_60),
    ];
    for (i, (wf, col)) in bars.iter().enumerate() {
        let bt = stagger_progress(intro_t, i, 0.045, 0.36, IbmCurve::ExpressiveEntrance);
        if bt <= 0.005 {
            continue;
        }
        let target_w = (emblem_w * wf).round();
        let cur_w = (target_w * bt).max(2.0);
        let dir = if i % 2 == 0 { -1.0 } else { 1.0 };
        let offset_x = (1.0 - bt) * dir * (28.0 * dp);
        let rx = cx - target_w * 0.5 + offset_x + if dir > 0.0 { target_w - cur_w } else { 0.0 };
        let ry = emblem_y + i as f32 * (bar_h + bar_gap);
        dl.fill_rect(
            Rect::new(rx, ry, cur_w, bar_h),
            alpha_scale(*col, master_a * bt),
        );
        if i >= 5 {
            let cut_w = (target_w * 0.28).round();
            dl.fill_rect(
                Rect::new(cx - cut_w * 0.5, ry, cut_w, bar_h),
                alpha_scale(bg, master_a),
            );
        }
    }

    // 4. Monumental `A U R A` wordmark — staggered letter-by-letter Expressive rise
    let letters = ["A", "U", "R", "A"];
    let word_sz = (64.0 * dp).round();
    let tracking = (16.0 * dp).round();
    let widths: Vec<f32> = letters
        .iter()
        .map(|l| measure_text(l, FontFace::PlexSansMedium, word_sz))
        .collect();
    let total_word_w: f32 =
        widths.iter().sum::<f32>() + tracking * (letters.len().saturating_sub(1) as f32);
    let mut lx = cx - total_word_w * 0.5;
    let word_y = cy - (18.0 * dp);
    let word_color = if app.theme.is_dark() {
        ibm::WHITE
    } else {
        ibm::GRAY_100
    };

    for (i, (ch, &cw)) in letters.iter().zip(widths.iter()).enumerate() {
        let lt = stagger_progress(
            (intro_t - 0.14).max(0.0),
            i,
            0.07,
            0.38,
            IbmCurve::ExpressiveEntrance,
        );
        if lt > 0.01 {
            let rise = (1.0 - lt) * (26.0 * dp);
            dl.draw_text(
                ch,
                lx,
                word_y + rise,
                FontFace::PlexSansMedium,
                word_sz,
                alpha_scale(word_color, master_a * lt),
            );
        }
        lx += cw + tracking;
    }

    // 5. Gliding IBM Blue 60 structural rule line + Cyan 40 leading accent square
    let rule_t = IbmCurve::ExpressiveStandard.sample(((intro_t - 0.36) / 0.38).clamp(0.0, 1.0));
    let rule_full_w = total_word_w.max(220.0 * dp);
    let rule_y = word_y + word_sz * 1.18 + (10.0 * dp);
    let rule_x0 = cx - rule_full_w * 0.5;
    if rule_t > 0.01 {
        let rw = rule_full_w * rule_t;
        dl.fill_rect(
            Rect::new(rule_x0, rule_y, rw, (2.5 * dp).max(2.0)),
            alpha_scale(ibm::BLUE_60, master_a),
        );
        let tip = (7.0 * dp).round();
        dl.fill_rect(
            Rect::new(rule_x0 + rw - tip * 0.5, rule_y - tip * 0.35, tip, tip),
            alpha_scale(ibm::CYAN_40, master_a),
        );
    }

    // 6. Subtitle & live device signature
    let sub_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.48) / 0.34).clamp(0.0, 1.0));
    if sub_t > 0.01 {
        let sub_text = "ALL-IN-ONE UNIVERSAL RUNTIME FOR ANDROID";
        let sub_sz = (12.0 * dp).round();
        let sub_fit = truncate_to_width(sub_text, FontFace::PlexMonoRegular, sub_sz, w - 48.0 * dp);
        let sub_w = measure_text(&sub_fit, FontFace::PlexMonoRegular, sub_sz);
        let sub_col = if app.theme.is_dark() {
            ibm::GRAY_30
        } else {
            ibm::GRAY_70
        };
        dl.draw_text(
            &sub_fit,
            cx - sub_w * 0.5,
            rule_y + (20.0 * dp) + (1.0 - sub_t) * (10.0 * dp),
            FontFace::PlexMonoRegular,
            sub_sz,
            alpha_scale(sub_col, master_a * sub_t),
        );

        let sub2 = format!(
            "{} · ANDROID {} · {}HZ",
            app.telemetry.model.to_uppercase(),
            app.telemetry.android_version,
            app.telemetry.refresh_hz
        );
        let sub2_sz = (11.0 * dp).round();
        let sub2_w = measure_text(&sub2, FontFace::PlexMonoRegular, sub2_sz);
        dl.draw_text(
            &sub2,
            cx - sub2_w * 0.5,
            rule_y + (42.0 * dp) + (1.0 - sub_t) * (10.0 * dp),
            FontFace::PlexMonoRegular,
            sub2_sz,
            alpha_scale(ibm::BLUE_40, master_a * sub_t),
        );
    }

    // 7. Bottom IBM brand footer & crisp 3dp progress bar
    let foot_t = IbmCurve::ExpressiveEntrance.sample(((intro_t - 0.25) / 0.35).clamp(0.0, 1.0));
    let pad = (20.0 * dp).round();
    let foot_sz = (11.0 * dp).round();
    let foot_col = if app.theme.is_dark() {
        ibm::GRAY_50
    } else {
        ibm::GRAY_60
    };
    let dev_label = "DEV-ICE SOFTWARE TECHNOLOGIES";
    let dev_w = measure_text(dev_label, FontFace::PlexMonoRegular, foot_sz);
    dl.draw_text(
        dev_label,
        pad,
        h - (36.0 * dp) + lift_y * 0.5,
        FontFace::PlexMonoRegular,
        foot_sz,
        alpha_scale(foot_col, master_a * foot_t),
    );
    let ver_raw = if app.runtime_state.aura_version.is_empty() {
        crate::aura_build_version()
    } else {
        app.runtime_state.aura_version.as_str()
    };
    let ver_full = format!("{} · IBM DESIGN", crate::format_aura_version(ver_raw));
    let ver_short = "IBM DESIGN".to_string();
    let ver = if pad * 2.0
        + dev_w
        + measure_text(&ver_full, FontFace::PlexMonoRegular, foot_sz)
        + (16.0 * dp)
        < w
    {
        ver_full
    } else {
        ver_short
    };
    let vw = measure_text(&ver, FontFace::PlexMonoRegular, foot_sz);
    if pad * 2.0 + dev_w + vw + (12.0 * dp) < w {
        dl.draw_text(
            &ver,
            w - pad - vw,
            h - (36.0 * dp) + lift_y * 0.5,
            FontFace::PlexMonoRegular,
            foot_sz,
            alpha_scale(foot_col, master_a * foot_t),
        );
    }
    let bar_h_bot = (3.0 * dp).round().max(2.0);
    let bar_y = h - bar_h_bot;
    dl.fill_rect(
        Rect::new(0.0, bar_y, w, bar_h_bot),
        alpha_scale(pal.border_subtle, master_a),
    );
    let prog = IbmCurve::ExpressiveStandard.sample(intro_t);
    dl.fill_rect(
        Rect::new(0.0, bar_y, w * prog, bar_h_bot),
        alpha_scale(ibm::BLUE_60, master_a),
    );
}

/// Draw playful IBM geometric touch pulses (expanding sharp square perimeter + center dot).
fn draw_touch_pulses(dl: &mut DisplayList, app: &AuraApp, dp: f32) {
    for p in &app.pulses {
        let t = p.progress();
        let alpha = ((1.0 - t) * 0.85).clamp(0.0, 1.0);
        if alpha <= 0.01 {
            continue;
        }
        let half = (8.0 + t * 24.0) * dp;
        let thick = (1.8 * dp).max(1.2);
        let col = alpha_scale(p.color, alpha);
        dl.stroke_rect(
            Rect::new(p.x - half, p.y - half, half * 2.0, half * 2.0),
            thick,
            col,
        );
        let inner = (3.0 * dp * (1.0 - t * 0.6)).max(1.5);
        dl.fill_rect(
            Rect::new(p.x - inner * 0.5, p.y - inner * 0.5, inner, inner),
            alpha_scale(p.color, alpha * 0.9),
        );
    }
}

fn render_top_shell(
    dl: &mut DisplayList,
    app: &AuraApp,
    _pal: Palette,
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    let bar_k = (ss / 0.85).clamp(0.0, 1.0);
    let dy = -bar_k * (m.top_bar.h + 24.0 * dp);
    let alpha = (1.0 - bar_k * 1.15).clamp(0.0, 1.0);
    if alpha <= 0.005 {
        return;
    }
    let bar = Rect::new(m.top_bar.x, m.top_bar.y + dy, m.top_bar.w, m.top_bar.h);
    dl.fill_rect(bar, alpha_scale(ibm::GRAY_100, alpha));
    dl.fill_rect(
        Rect::new(
            0.0,
            bar.y + bar.h - (1.0 * dp).max(1.0),
            bar.w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(ibm::GRAY_80, alpha),
    );

    let right_limit = m.top_canvas_btn.x - 12.0 * dp;
    let title_sz = (15.0 * dp).round();
    let text_y = bar.y + ((bar.h - title_sz * 1.25) * 0.5).round();
    let mut meta_start_x;

    if app.kiosk_mode {
        // Kiosk Setup / Installer header: zero Hamburger, zero SideNav, zero Command Palette
        let x1 = bar.x + 16.0 * dp;
        let kiosk_title = if app.dios_setup.is_some() {
            "AURA DIOS INSTALLER"
        } else if app.setup_wizard.is_some() {
            app.strings().setup_header_title
        } else {
            "AURA INSTALLER"
        };
        dl.draw_text(
            kiosk_title,
            x1,
            text_y,
            FontFace::PlexSansMedium,
            title_sz,
            alpha_scale(ibm::WHITE, alpha),
        );
        meta_start_x = x1 + measure_text(kiosk_title, FontFace::PlexSansMedium, title_sz);
    } else {
        // Leftmost IBM Carbon Hamburger menu button (`☰ ↔ ✕`) + clean `AURA` title (NO `DEV-ICE` text)
        let menu_rect = Rect::new(
            m.top_menu_btn.x,
            m.top_menu_btn.y + dy,
            m.top_menu_btn.w,
            m.top_menu_btn.h,
        );
        let menu_pressed = app.pressed_action.as_ref() == Some(&UiAction::ToggleSideNav);
        if menu_pressed {
            dl.fill_rect(menu_rect, alpha_scale(ibm::GRAY_80, alpha));
        }
        let menu_icon_sz = (20.0 * dp).round();
        let morph = match m.nav_placement {
            NavPlacement::OverlayDrawer => app.sidenav.progress,
            NavPlacement::DockedSideNav => 0.0,
        };
        draw_hamburger_morph(
            dl,
            menu_rect.x + ((menu_rect.w - menu_icon_sz) * 0.5).round(),
            menu_rect.y + ((menu_rect.h - menu_icon_sz) * 0.5).round(),
            menu_icon_sz,
            morph,
            alpha_scale(
                if app.sidenav.open && m.nav_placement == NavPlacement::OverlayDrawer {
                    ibm::BLUE_40
                } else {
                    ibm::WHITE
                },
                alpha,
            ),
        );
        if ss < 0.25 {
            hits.push((menu_rect, UiAction::ToggleSideNav));
        }

        let x1 = menu_rect.x + menu_rect.w + 4.0 * dp;
        dl.draw_text(
            "AURA",
            x1,
            text_y,
            FontFace::PlexSansMedium,
            title_sz,
            alpha_scale(ibm::WHITE, alpha),
        );
        let x2 = x1 + measure_text("AURA", FontFace::PlexSansMedium, title_sz);
        if ss < 0.25 {
            hits.push((
                Rect::new(x1 - 4.0 * dp, bar.y, (x2 - x1) + 8.0 * dp, bar.h),
                UiAction::ToggleCommandPalette,
            ));
        }

        let cmd_sz = (10.5 * dp).round();
        let cmd_lbl = "CMD+K";
        let cmd_w = measure_text(cmd_lbl, FontFace::PlexMonoRegular, cmd_sz) + 12.0 * dp;
        let cmd_x = x2 + 10.0 * dp;
        meta_start_x = x2;
        if cmd_x + cmd_w < right_limit {
            let cmd_h = (22.0 * dp).round();
            let cmd_rect = Rect::new(cmd_x, bar.y + ((bar.h - cmd_h) * 0.5).round(), cmd_w, cmd_h);
            dl.fill_rect(
                cmd_rect,
                alpha_scale(
                    if app.command_palette.open {
                        ibm::BLUE_60
                    } else {
                        ibm::GRAY_90
                    },
                    alpha,
                ),
            );
            dl.stroke_rect(
                cmd_rect,
                (1.0 * dp).max(1.0),
                alpha_scale(
                    if app.command_palette.open {
                        ibm::BLUE_40
                    } else {
                        ibm::GRAY_70
                    },
                    alpha,
                ),
            );
            dl.draw_text(
                cmd_lbl,
                cmd_rect.x + 6.0 * dp,
                cmd_rect.y + ((cmd_rect.h - cmd_sz * 1.25) * 0.5).round(),
                FontFace::PlexMonoRegular,
                cmd_sz,
                alpha_scale(ibm::GRAY_10, alpha),
            );
            if ss < 0.25 {
                hits.push((cmd_rect, UiAction::ToggleCommandPalette));
            }
            meta_start_x = cmd_rect.x + cmd_rect.w;
        }
    }

    let mut meta = String::new();
    if !app.runtime_state.aura_version.is_empty() {
        meta.push_str(&format!(
            "{} · ",
            crate::format_aura_version(&app.runtime_state.aura_version)
        ));
    }
    meta.push_str(&format!(
        "SLOT {}",
        app.telemetry
            .active_slot
            .trim_start_matches('_')
            .to_uppercase()
    ));
    if let Some(bat) = app.telemetry.battery_pct {
        meta.push_str(&format!(" · {bat}%"));
    }
    meta.push_str(&format!(" · {}HZ", app.telemetry.refresh_hz));
    let meta_sz = (11.5 * dp).round();
    let meta_w = measure_text(&meta, FontFace::PlexMonoRegular, meta_sz);
    if meta_start_x + 20.0 * dp + meta_w < right_limit {
        let div_x = meta_start_x + 12.0 * dp;
        dl.fill_rect(
            Rect::new(
                div_x,
                bar.y + (14.0 * dp).round(),
                (1.0 * dp).max(1.0),
                m.top_bar.h - 28.0 * dp,
            ),
            alpha_scale(ibm::GRAY_70, alpha),
        );
        dl.draw_text(
            &meta,
            div_x + 12.0 * dp,
            bar.y + ((m.top_bar.h - meta_sz * 1.25) * 0.5).round(),
            FontFace::PlexMonoRegular,
            meta_sz,
            alpha_scale(ibm::GRAY_30, alpha),
        );
    }

    let icon_sz = (20.0 * dp).round();
    for (orig_rect, icon, action, color) in [
        (
            m.top_canvas_btn,
            CarbonIcon::Orbit,
            UiAction::ToggleShowcase,
            if app.kinetic.enabled {
                ibm::BLUE_40
            } else {
                ibm::GRAY_30
            },
        ),
        (
            m.top_theme_btn,
            CarbonIcon::Contrast,
            UiAction::CycleTheme,
            ibm::GRAY_10,
        ),
        (
            m.top_rotate_btn,
            CarbonIcon::Rotate,
            UiAction::CycleRotation,
            ibm::GRAY_10,
        ),
        (
            m.top_exit_btn,
            CarbonIcon::Exit,
            UiAction::RequestExit,
            ibm::RED_50,
        ),
    ] {
        let rect = Rect::new(orig_rect.x, orig_rect.y + dy, orig_rect.w, orig_rect.h);
        let pressed = app.pressed_action.as_ref() == Some(&action);
        if pressed {
            dl.fill_rect(rect, alpha_scale(ibm::GRAY_80, alpha));
        }
        dl.fill_rect(
            Rect::new(rect.x, rect.y, (1.0 * dp).max(1.0), rect.h),
            alpha_scale(ibm::GRAY_80, alpha),
        );
        draw_icon(
            dl,
            icon,
            rect.x + ((rect.w - icon_sz) * 0.5).round(),
            rect.y + ((rect.h - icon_sz) * 0.5).round(),
            icon_sz,
            alpha_scale(color, alpha),
        );
        if ss < 0.25 {
            hits.push((rect, action));
        }
    }
}

fn render_navigation(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let m = app.metrics;
    let dp = m.dp;
    let s = app.strings();
    let nav_k = (ss / 0.85).clamp(0.0, 1.0);
    let alpha = (1.0 - nav_k * 1.15).clamp(0.0, 1.0);
    if alpha <= 0.005 {
        return;
    }

    let is_overlay = m.nav_placement == NavPlacement::OverlayDrawer;
    if is_overlay && !app.sidenav.is_visible() {
        return;
    }

    let drawer_p = if is_overlay {
        app.sidenav.progress.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let tf = app.nav_transition.sample();
    let swing_dx = tf.drawer_swing_dp * dp;

    // In Portrait overlay mode, render ~65% Carbon Scrim over the unchanged screen & block underlying taps
    if is_overlay {
        let scrim_top = m.trust_bar.y + m.trust_bar.h;
        let scrim_alpha = (0.65 * drawer_p * alpha).clamp(0.0, 1.0);
        let scrim = Rect::new(
            0.0,
            scrim_top,
            m.width as f32,
            (m.height as f32 - scrim_top).max(0.0),
        );
        dl.fill_rect(scrim, alpha_scale(ibm::GRAY_100, scrim_alpha));
        if app.sidenav.open && ss < 0.25 {
            // Block underlying content hits while overlay drawer is open; tapping scrim closes drawer
            hits.clear();
            hits.push((scrim, UiAction::CloseSideNav));
        }
    }

    let slide_x = if is_overlay {
        -(m.nav_bar.w + 8.0 * dp) * (1.0 - drawer_p)
    } else {
        -nav_k * (m.nav_bar.w + 28.0 * dp)
    } + swing_dx;
    let nav_bar = Rect::new(m.nav_bar.x + slide_x, m.nav_bar.y, m.nav_bar.w, m.nav_bar.h);
    let panel_alpha = alpha
        * if is_overlay {
            (0.25 + drawer_p * 0.75).min(1.0)
        } else {
            1.0
        };

    dl.fill_rect(
        nav_bar,
        alpha_scale(pal.layer_01.with_alpha(248), panel_alpha),
    );
    dl.fill_rect(
        Rect::new(
            nav_bar.x + nav_bar.w - (1.0 * dp).max(1.0),
            nav_bar.y,
            (1.0 * dp).max(1.0),
            nav_bar.h,
        ),
        alpha_scale(pal.border_subtle, panel_alpha),
    );

    let in_recovery = app.root_schema.context == ExecutionContext::CustomRecovery;
    let unrooted = app
        .root_schema
        .capabilities
        .family
        .is_none_or(|f| f == RootFamily::None);
    let active_mods = app.telemetry.modules.iter().filter(|mo| mo.enabled).count();

    let route_meta = |tab: NavTab| -> (&'static str, CarbonIcon, Option<(String, BadgeTone)>) {
        match tab {
            NavTab::Overview => (s.nav_overview, CarbonIcon::Dashboard, None),
            NavTab::Rescue => (s.nav_rescue, CarbonIcon::Install, None),
            NavTab::Root => {
                let badge = if in_recovery {
                    Some(("BOOTMODE".into(), BadgeTone::Warning))
                } else if unrooted {
                    Some(("ROOT".into(), BadgeTone::Neutral))
                } else {
                    None
                };
                (s.nav_root, CarbonIcon::Shield, badge)
            }
            NavTab::Modules => {
                let badge = if active_mods > 0 {
                    Some((active_mods.to_string(), BadgeTone::Info))
                } else {
                    None
                };
                (s.nav_modules, CarbonIcon::Modules, badge)
            }
            NavTab::Terminal => (s.nav_terminal, CarbonIcon::Terminal, None),
            NavTab::Linux => {
                let badge = if in_recovery {
                    Some(("BOOTMODE".into(), BadgeTone::Warning))
                } else {
                    None
                };
                (s.nav_linux, CarbonIcon::Linux, badge)
            }
            NavTab::Files => (s.nav_files, CarbonIcon::Folder, None),
            NavTab::DeskInstrument => (
                "Desk Instrument",
                CarbonIcon::Dashboard,
                Some(("LIVE".to_string(), BadgeTone::Info)),
            ),
            NavTab::SlotsAndStorage => (s.nav_slots, CarbonIcon::Layers, None),
            NavTab::RecoveryAndSeamless => (s.nav_recovery, CarbonIcon::Rescue, None),
            NavTab::SecurityAndHardware => (
                if app.language == Language::De {
                    "Sicherheit & Hardware"
                } else {
                    "Security & Hardware"
                },
                CarbonIcon::Shield,
                None,
            ),
            NavTab::System => (s.nav_system, CarbonIcon::Settings, None),
        }
    };

    // Reserve pinned bottom footer for `System`
    let footer_h = (52.0 * dp).round();
    let footer_rect = Rect::new(
        nav_bar.x,
        nav_bar.y + nav_bar.h - footer_h,
        nav_bar.w,
        footer_h,
    );
    let list_clip = Rect::new(
        nav_bar.x,
        nav_bar.y,
        nav_bar.w,
        (nav_bar.h - footer_h).max(40.0),
    );

    // Compact row metrics when height is short (e.g. CompactLandscape)
    let compact_h = list_clip.h < 520.0 * dp;
    let grp_hdr_h = if compact_h {
        (22.0 * dp).round()
    } else {
        (26.0 * dp).round()
    };
    let item_h = if compact_h {
        (36.0 * dp).round()
    } else {
        (42.0 * dp).round()
    };
    let ind_thick = (3.0 * dp).round();

    dl.push_clip(list_clip);
    let mut y = nav_bar.y + (8.0 * dp).round() - app.sidenav.scroll_offset;
    let profile = app.onboarding.profile;
    for group in NavGroup::ORDERED {
        let primary_tabs: Vec<NavTab> = NavTab::ALL
            .iter()
            .copied()
            .filter(|t| {
                t.is_enabled_in_ui() && t.group() == Some(group) && profile.is_primary_tab(*t)
            })
            .collect();
        if primary_tabs.is_empty() {
            continue;
        }
        let grp_lbl = group.label(app.language);
        dl.draw_text(
            grp_lbl,
            nav_bar.x + 14.0 * dp,
            y + 6.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_helper, panel_alpha),
        );
        y += grp_hdr_h;

        for tab in primary_tabs {
            let (label, icon, badge) = route_meta(tab);
            let rect = Rect::new(nav_bar.x, y, nav_bar.w, item_h);
            draw_sidenav_item(
                dl,
                app,
                pal,
                rect,
                tab,
                label,
                icon,
                badge.as_ref().map(|(t, tone)| (t.as_str(), *tone)),
                ind_thick,
                dp,
                panel_alpha,
                ss,
                is_overlay,
                Some(list_clip),
                hits,
            );
            y += item_h;
        }
        y += if compact_h { 4.0 * dp } else { 8.0 * dp };
    }

    let hidden_tabs: Vec<NavTab> = profile
        .hidden_tabs()
        .into_iter()
        .filter(|t| t.is_enabled_in_ui())
        .collect();
    if !hidden_tabs.is_empty() {
        let more_rect = Rect::new(nav_bar.x, y, nav_bar.w, grp_hdr_h + 6.0 * dp);
        let arrow = if app.onboarding.sidenav_more_expanded {
            "[-]"
        } else {
            "[+]"
        };
        let more_lbl = format!("{} {} ({})", arrow, s.sidenav_more_label, hidden_tabs.len());
        if more_rect.y + more_rect.h >= list_clip.y && more_rect.y <= list_clip.y + list_clip.h {
            dl.fill_rect(more_rect, alpha_scale(pal.layer_02, panel_alpha * 0.65));
            dl.draw_text(
                &more_lbl,
                more_rect.x + 14.0 * dp,
                more_rect.y + 7.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.link_primary, panel_alpha),
            );
            if ss < 0.25 && (!is_overlay || app.sidenav.open) {
                hits.push((
                    clip_rect(more_rect, (list_clip.y, list_clip.y + list_clip.h)),
                    UiAction::ToggleSideNavMore,
                ));
            }
        }
        y += more_rect.h + 2.0 * dp;
        if app.onboarding.sidenav_more_expanded {
            for tab in hidden_tabs {
                let (label, icon, badge) = route_meta(tab);
                let rect = Rect::new(nav_bar.x, y, nav_bar.w, item_h);
                draw_sidenav_item(
                    dl,
                    app,
                    pal,
                    rect,
                    tab,
                    label,
                    icon,
                    badge.as_ref().map(|(t, tone)| (t.as_str(), *tone)),
                    ind_thick,
                    dp,
                    panel_alpha,
                    ss,
                    is_overlay,
                    Some(list_clip),
                    hits,
                );
                y += item_h;
            }
        }
    }
    dl.pop_clip();

    // Bottom-pinned `System` entry with crisp Carbon top divider
    dl.fill_rect(
        Rect::new(
            footer_rect.x,
            footer_rect.y,
            footer_rect.w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(pal.border_subtle, panel_alpha),
    );
    let (sys_lbl, sys_icon, sys_badge) = route_meta(NavTab::System);
    draw_sidenav_item(
        dl,
        app,
        pal,
        Rect::new(
            footer_rect.x,
            footer_rect.y + (1.0 * dp).max(1.0),
            footer_rect.w,
            footer_rect.h - (1.0 * dp).max(1.0),
        ),
        NavTab::System,
        sys_lbl,
        sys_icon,
        sys_badge.as_ref().map(|(t, tone)| (t.as_str(), *tone)),
        ind_thick,
        dp,
        panel_alpha,
        ss,
        is_overlay,
        None,
        hits,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_sidenav_item(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    rect: Rect,
    tab: NavTab,
    label: &str,
    icon: CarbonIcon,
    badge: Option<(&str, BadgeTone)>,
    ind_thick: f32,
    dp: f32,
    alpha: f32,
    ss: f32,
    is_overlay: bool,
    clip_box: Option<Rect>,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    if let Some(cb) = clip_box
        && (rect.y + rect.h < cb.y || rect.y > cb.y + cb.h)
    {
        return;
    }

    let active = app.active_tab == tab;
    let pressed = app.pressed_action.as_ref() == Some(&UiAction::SelectTab(tab));
    let key_focused = app.sidenav.key_nav_active
        && NavTab::ENABLED.get(app.sidenav.focused_index).copied() == Some(tab);

    if pressed {
        dl.fill_rect(rect, alpha_scale(pal.layer_hover, alpha));
    } else if active {
        dl.fill_rect(rect, alpha_scale(pal.layer_selected, alpha));
    }
    if active {
        dl.fill_rect(
            Rect::new(rect.x, rect.y, ind_thick, rect.h),
            alpha_scale(pal.interactive, alpha),
        );
    }
    if key_focused {
        dl.stroke_rect(
            rect.inset(1.0),
            (2.0 * dp).max(1.5),
            alpha_scale(pal.link_primary, alpha),
        );
    }

    let fg = alpha_scale(
        if active {
            pal.text_primary
        } else {
            pal.text_secondary
        },
        alpha,
    );
    let icon_color = alpha_scale(
        if active {
            pal.link_primary
        } else {
            pal.text_secondary
        },
        alpha,
    );
    let isz = (17.0 * dp).round();
    draw_icon(
        dl,
        icon,
        rect.x + 14.0 * dp,
        rect.y + ((rect.h - isz) * 0.5).round(),
        isz,
        icon_color,
    );

    let badge_reserve = if badge.is_some() {
        68.0 * dp
    } else {
        12.0 * dp
    };
    let lsz = (13.0 * dp).round();
    let fit = truncate_to_width(
        label,
        if active {
            FontFace::PlexSansMedium
        } else {
            FontFace::PlexSansRegular
        },
        lsz,
        (rect.w - 42.0 * dp - badge_reserve).max(40.0),
    );
    dl.draw_text(
        &fit,
        rect.x + 40.0 * dp,
        rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
        if active {
            FontFace::PlexSansMedium
        } else {
            FontFace::PlexSansRegular
        },
        lsz,
        fg,
    );

    if let Some((btxt, tone)) = badge {
        let (tbg, tfg) = badge_colors(tone, pal);
        let bw = (measure_text(btxt, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 12.0 * dp)
            .clamp(22.0 * dp, 64.0 * dp);
        let bh = (18.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                rect.x + rect.w - bw - 10.0 * dp,
                rect.y + ((rect.h - bh) * 0.5).round(),
                bw,
                bh,
            ),
            btxt,
            alpha_scale(tbg, alpha),
            alpha_scale(tfg, alpha),
            dp,
        );
    }

    if ss < 0.25 && (!is_overlay || app.sidenav.open) {
        let hit_rect = match clip_box {
            Some(cb) => clip_rect(rect, (cb.y, cb.y + cb.h)),
            None => rect,
        };
        if hit_rect.h > 4.0 {
            hits.push((hit_rect, UiAction::SelectTab(tab)));
        }
    }
}

/// Permanent, non-spoofable Trust Bar rendered beneath the top header (`ANDROID · 120 HZ` |
/// `RAM-RECOVERY · ISOLATED` | `NATIVE RECOVERY · OFFLINE`).
fn render_trust_bar(dl: &mut DisplayList, app: &AuraApp, pal: Palette) {
    let m = app.metrics;
    let dp = m.dp;
    let bar = m.trust_bar;
    let mode = app.runtime_state.trust_mode;
    let (tone_bg, tone_fg) = badge_colors(mode.tone(), pal);

    dl.fill_rect(bar, ibm::GRAY_90);
    dl.fill_rect(Rect::new(bar.x, bar.y, (3.0 * dp).max(2.0), bar.h), tone_fg);
    dl.fill_rect(
        Rect::new(
            bar.x,
            bar.y + bar.h - (1.0 * dp).max(1.0),
            bar.w,
            (1.0 * dp).max(1.0),
        ),
        ibm::GRAY_80,
    );

    let sz = (9.5 * dp).round().max(9.0);
    let ty = bar.y + ((bar.h - sz * 1.25) * 0.5).round();
    let dot_r = (2.8 * dp).max(2.0);
    dl.fill_circle(bar.x + 12.0 * dp, bar.y + bar.h * 0.5, dot_r, tone_fg);
    dl.draw_text(
        mode.label(),
        bar.x + 21.0 * dp,
        ty,
        FontFace::PlexMonoRegular,
        sz,
        ibm::GRAY_10,
    );

    let right_tag = if mode == crate::TrustBarMode::NativeRecoveryOffline {
        match app.recovery_tools_ui.fbe_status {
            Some(true) => "FBE UNLOCKED",
            Some(false) | None => "FBE LOCKED",
        }
    } else if app.runtime_state.write_guard_active {
        "WRITE-GUARD · AVB"
    } else if app.seamless_policy.strict_mode {
        "STRICT MODE"
    } else if app.runtime_state.seamless_key_paired {
        "ZERO-TRUST · KEY PAIRED"
    } else {
        "ZERO-TRUST · KEY UNPAIRED"
    };
    let rt_w = measure_text(right_tag, FontFace::PlexMonoRegular, sz);
    if bar.w > rt_w + 220.0 * dp {
        dl.fill_rect(
            Rect::new(
                bar.x + bar.w - rt_w - 20.0 * dp,
                bar.y,
                rt_w + 20.0 * dp,
                bar.h - 1.0,
            ),
            tone_bg.with_alpha(90),
        );
        dl.draw_text(
            right_tag,
            bar.x + bar.w - rt_w - 10.0 * dp,
            ty,
            FontFace::PlexMonoRegular,
            sz,
            if app.seamless_policy.strict_mode || app.runtime_state.write_guard_active {
                ibm::YELLOW_30
            } else {
                tone_fg
            },
        );
    }
}

/// Compact Carbon inline banner shown ONLY when `is_temp_root && !zygote_synced`.
/// Renders nothing in standard unlocked/simulated sessions (preserves golden hashes).
#[allow(clippy::too_many_arguments)]
fn render_zygote_sync_banner(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    y: f32,
    cw: f32,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
    ss_alpha: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if !(app.runtime_state.is_temp_root && !app.runtime_state.zygote_synced) {
        return y;
    }
    let s = app.strings();
    let card_h = (116.0 * dp).round();
    let card = Rect::new(x0, y, cw, card_h);
    if ss_alpha > 0.01 && is_visible(card, clip) {
        let (wbg, wfg) = badge_colors(BadgeTone::Warning, pal);
        dl.fill_rect(card, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(card, (1.0 * dp).max(1.0), alpha_scale(wfg, ss_alpha));
        dl.fill_rect(
            Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
            alpha_scale(wfg, ss_alpha),
        );
        dl.draw_text(
            s.zygote_sync_banner_title,
            card.x + 14.0 * dp,
            card.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let badge = s.locked_bl_write_guard_badge;
        let bw = (measure_text(badge, FontFace::PlexMonoRegular, (9.0 * dp).round()) + 14.0 * dp)
            .min(cw * 0.55);
        if app.runtime_state.write_guard_active {
            draw_carbon_tag(
                dl,
                Rect::new(
                    card.x + card.w - bw - 14.0 * dp,
                    card.y + 12.0 * dp,
                    bw,
                    (18.0 * dp).round(),
                ),
                badge,
                alpha_scale(wbg, ss_alpha),
                alpha_scale(wfg, ss_alpha),
                dp,
            );
        }
        draw_text_wrapped_dl(
            dl,
            s.zygote_sync_banner_body,
            card.x + 14.0 * dp,
            card.y + 34.0 * dp,
            (cw - 28.0 * dp).max(120.0),
            FontFace::PlexSansRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
            Some(2),
        );
        let btn_w = (320.0 * dp).min(cw - 28.0 * dp);
        let btn_h = (32.0 * dp).round();
        draw_carbon_button(
            dl,
            app,
            Rect::new(card.x + 14.0 * dp, card.y + 72.0 * dp, btn_w, btn_h),
            s.soft_reboot_keep_temp_root_btn,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TriggerSoftReboot,
        );
    }
    y + card_h + 12.0 * dp
}

/// Power/Reboot panel shown ONLY in Temporary-Root mode (`Soft-Reboot` primary, `Cold-Reboot` marked).
#[allow(clippy::too_many_arguments)]
fn render_temp_root_power_controls(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    y: f32,
    cw: f32,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
    ss_alpha: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if !app.runtime_state.is_temp_root {
        return y;
    }
    let s = app.strings();
    let card_h = (74.0 * dp).round();
    let card = Rect::new(x0, y, cw, card_h);
    if ss_alpha > 0.01 && is_visible(card, clip) {
        dl.fill_rect(card, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(
            card,
            (1.0 * dp).max(1.0),
            alpha_scale(pal.border_subtle, ss_alpha),
        );
        dl.draw_text(
            if app.language == Language::De {
                "TEMP-ROOT NEUSTART-STEUERUNG"
            } else {
                "TEMP-ROOT POWER CONTROLS"
            },
            card.x + 14.0 * dp,
            card.y + 10.0 * dp,
            FontFace::PlexMonoRegular,
            (9.5 * dp).round(),
            alpha_scale(pal.text_helper, ss_alpha),
        );
        let gap = (8.0 * dp).round();
        let half_w = ((cw - 28.0 * dp - gap) * 0.5).max(100.0);
        let btn_h = (32.0 * dp).round();
        draw_carbon_button(
            dl,
            app,
            Rect::new(card.x + 14.0 * dp, card.y + 30.0 * dp, half_w, btn_h),
            s.soft_reboot_keep_temp_root_btn,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TriggerSoftReboot,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(
                card.x + 14.0 * dp + half_w + gap,
                card.y + 30.0 * dp,
                half_w,
                btn_h,
            ),
            s.cold_reboot_ends_temp_root_btn,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TriggerColdReboot,
        );
    }
    y + card_h + 12.0 * dp
}

#[allow(clippy::too_many_arguments)]
fn render_recovery_and_seamless(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let s = app.strings();
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);
    let rt = &app.runtime_state;

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::RecoveryAndSeamless,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        s.recovery_seamless_eyebrow,
        s.recovery_seamless_title,
        s.recovery_seamless_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);

    // 1. Active Trust & Strict Mode card
    let strict_av = app.capability_availability(CapabilityId::SeamlessPathBRamRecovery);
    let status_h = (96.0 * dp).round();
    let status_card = Rect::new(x0, y, cw, status_h);
    if ss_alpha > 0.01 && is_visible(status_card, clip) {
        let (tbg, tfg) = badge_colors(rt.trust_mode.tone(), pal);
        dl.fill_rect(status_card, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(
                status_card.x,
                status_card.y,
                (3.0 * dp).round(),
                status_card.h,
            ),
            alpha_scale(tfg, ss_alpha),
        );
        let tag_lbl = if app.seamless_policy.strict_mode {
            "STRICT"
        } else {
            "STANDARD"
        };
        let tag_w = (76.0 * dp).round();
        dl.draw_text(
            &truncate_to_width(
                rt.trust_mode.label(),
                FontFace::PlexSansMedium,
                (15.0 * dp).round(),
                (status_card.w - tag_w - 38.0 * dp).max(80.0),
            ),
            status_card.x + 14.0 * dp,
            status_card.y + 14.0 * dp,
            FontFace::PlexSansMedium,
            (15.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let detail = if app.seamless_policy.strict_mode {
            "Strict Mode ON — Path B disabled, direct Ed25519 handoff to Native Recovery."
        } else {
            "Standard Zero-Trust — Path A/B/C enabled with physical evdev gate."
        };
        dl.draw_text(
            &truncate_to_width(
                detail,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                cw - 130.0 * dp,
            ),
            status_card.x + 14.0 * dp,
            status_card.y + 40.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        draw_carbon_tag(
            dl,
            Rect::new(
                status_card.x + status_card.w - tag_w - 14.0 * dp,
                status_card.y + 14.0 * dp,
                tag_w,
                (22.0 * dp).round(),
            ),
            tag_lbl,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        let btn_w = (232.0 * dp).min(cw - 28.0 * dp);
        let btn_h = (32.0 * dp).round();
        let strict_rect = Rect::new(
            status_card.x + 14.0 * dp,
            status_card.y + 56.0 * dp,
            btn_w,
            btn_h,
        );
        let strict_lbl = if app.seamless_policy.strict_mode {
            "Strict Mode: ON"
        } else {
            "Strict Mode: OFF"
        };
        if let CapabilityAvailability::Unavailable { badge, .. } = strict_av {
            draw_disabled_carbon_button(
                dl,
                strict_rect,
                strict_lbl,
                badge,
                CapabilityId::SeamlessPathBRamRecovery,
                pal,
                dp,
                ss_alpha,
                clip,
                hits,
            );
        } else {
            draw_carbon_button(
                dl,
                app,
                strict_rect,
                strict_lbl,
                CarbonIcon::Shield,
                alpha_scale(
                    if app.seamless_policy.strict_mode {
                        pal.button_danger
                    } else {
                        pal.button_secondary
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::ToggleStrictMode,
            );
        }
    }
    y += status_h + 12.0 * dp;

    // 2. Three-Tier Escalation Matrix
    for tier in SeamlessTier::ALL {
        let cap_id = match tier {
            SeamlessTier::LiveAb => CapabilityId::SeamlessPathALiveAbFlash,
            SeamlessTier::RamSoftRecovery => CapabilityId::SeamlessPathBRamRecovery,
            SeamlessTier::NativeRecovery => CapabilityId::SeamlessPathCNativeRecovery,
        };
        let cap_av = app.capability_availability(cap_id);
        let blocked_by_cap = cap_av.badge();
        let blocked_by_strict = blocked_by_cap.is_none()
            && tier == SeamlessTier::RamSoftRecovery
            && app.seamless_policy.strict_mode;
        let blocked = blocked_by_cap.is_some() || blocked_by_strict;
        let card_h = (114.0 * dp).round();
        let card = Rect::new(x0, y, cw, card_h);
        if ss_alpha > 0.01 && is_visible(card, clip) {
            let is_disabled = blocked_by_cap.is_some();
            let accent_tone = if blocked {
                BadgeTone::Danger
            } else {
                tier.trust_mode().tone()
            };
            let (tbg, tfg) = badge_colors(accent_tone, pal);
            dl.fill_rect(
                card,
                alpha_scale(
                    if is_disabled {
                        pal.surface_disabled
                    } else {
                        card_bg
                    },
                    ss_alpha,
                ),
            );
            if is_disabled {
                dl.stroke_rect(
                    card,
                    (1.0 * dp).max(1.0),
                    alpha_scale(pal.border_disabled, ss_alpha),
                );
            }
            dl.fill_rect(
                Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
                alpha_scale(if is_disabled { pal.text_disabled } else { tfg }, ss_alpha),
            );
            dl.draw_text(
                tier.label(app.language),
                card.x + 14.0 * dp,
                card.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            let (badge_txt, tag_bg, tag_fg) = if let Some(b) = blocked_by_cap {
                let (cbg, cfg) = capability_badge_colors(b, pal);
                (b.label(), cbg, cfg)
            } else if blocked_by_strict {
                ("BLOCKED BY STRICT MODE", tbg, tfg)
            } else {
                (tier.trust_mode().label(), tbg, tfg)
            };
            let bw = (measure_text(badge_txt, FontFace::PlexMonoRegular, (9.5 * dp).round())
                + 16.0 * dp)
                .min(200.0 * dp);
            draw_carbon_tag(
                dl,
                Rect::new(
                    card.x + card.w - bw - 14.0 * dp,
                    card.y + 12.0 * dp,
                    bw,
                    (20.0 * dp).round(),
                ),
                badge_txt,
                alpha_scale(tag_bg, ss_alpha),
                alpha_scale(tag_fg, ss_alpha),
                dp,
            );
            let desc_txt = if let Some(reason) = cap_av.reason(app.language) {
                reason
            } else {
                tier.description(app.language)
            };
            draw_text_wrapped_dl(
                dl,
                desc_txt,
                card.x + 14.0 * dp,
                card.y + 38.0 * dp,
                (cw - 28.0 * dp).max(120.0),
                FontFace::PlexSansRegular,
                (11.5 * dp).round(),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
                Some(2),
            );
            let btn_w = (232.0 * dp).min(cw - 28.0 * dp);
            let btn_h = (32.0 * dp).round();
            let btn_rect = Rect::new(card.x + 14.0 * dp, card.y + 72.0 * dp, btn_w, btn_h);
            if let Some(badge) = blocked_by_cap {
                draw_disabled_carbon_button(
                    dl,
                    btn_rect,
                    tier.label(app.language),
                    badge,
                    cap_id,
                    pal,
                    dp,
                    ss_alpha,
                    clip,
                    hits,
                );
            } else {
                let action = if app.kinetic_curtain.is_active() {
                    UiAction::AbortKineticCurtain
                } else {
                    UiAction::PreviewKineticCurtain(tier)
                };
                let lbl = if app.kinetic_curtain.is_active() {
                    s.abort_curtain_btn
                } else {
                    s.preview_curtain_btn
                };
                draw_carbon_button(
                    dl,
                    app,
                    btn_rect,
                    lbl,
                    CarbonIcon::Orbit,
                    alpha_scale(
                        if blocked_by_strict {
                            pal.button_secondary
                        } else {
                            pal.interactive
                        },
                        ss_alpha,
                    ),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    action,
                );
            }
        }
        y += card_h + 10.0 * dp;
    }

    // 3. Zero-Trust Hardening Posture & Audit Log card
    let audit_rows = rt.recent_audit_entries.len().min(3);
    let posture_h = (156.0 * dp + (audit_rows as f32) * 18.0 * dp).round();
    let posture = Rect::new(x0, y, cw, posture_h);
    if ss_alpha > 0.01 && is_visible(posture, clip) {
        dl.fill_rect(posture, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(posture.x, posture.y, (3.0 * dp).round(), posture.h),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        dl.draw_text(
            s.zero_trust_posture,
            posture.x + 14.0 * dp,
            posture.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let lines = [
            "Physical Input Gate : EVIOCGRAB · rejects uinput/BUS_VIRTUAL".to_string(),
            "Hardware Kill-Switch: Power + Vol- hold >= 5000ms (evdev)".to_string(),
            format!(
                "Ed25519 Handoff Key : {} · Nonce #{}",
                if rt.seamless_key_paired {
                    "PAIRED (0600)"
                } else {
                    "MISSING"
                },
                rt.seamless_nonce_counter
            ),
            format!(
                "Offline Job Queue   : {} pending (/metadata/aura/queue.toml)",
                rt.pending_offline_jobs
            ),
            format!("Audit Log           : {}", s.audit_log_label),
        ];
        let mut ly = posture.y + 40.0 * dp;
        for line in lines {
            dl.draw_text(
                &truncate_to_width(
                    &line,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    cw - 28.0 * dp,
                ),
                posture.x + 14.0 * dp,
                ly,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            ly += 19.0 * dp;
        }
        ly += 4.0 * dp;
        for entry in rt.recent_audit_entries.iter().take(3) {
            let row = format!(
                "[{}] {} · {} ({})",
                entry.outcome.to_uppercase(),
                entry.event,
                entry.tier,
                entry.detail
            );
            dl.draw_text(
                &truncate_to_width(
                    &row,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                posture.x + 14.0 * dp,
                ly,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.link_primary, ss_alpha),
            );
            ly += 18.0 * dp;
        }
    }
    y += posture_h + 12.0 * dp;

    // 4. Donor Recovery Converter card (TWRP / OrangeFox / PBRP / Lineage -> AURA Recovery).
    let rec_flash_av = app.capability_availability(CapabilityId::RecoveryLiveFlash);
    let donor_h = if rec_flash_av.is_available() {
        (136.0 * dp).round()
    } else {
        (178.0 * dp).round()
    };
    let donor_rect = Rect::new(x0, y, cw, donor_h);
    if ss_alpha > 0.01 && is_visible(donor_rect, clip) {
        dl.fill_rect(donor_rect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(donor_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(donor_rect.x, donor_rect.y, (3.0 * dp).round(), donor_rect.h),
            alpha_scale(pal.support_info, ss_alpha),
        );
        dl.draw_text(
            if app.language == Language::De {
                "Universeller Recovery-Konverter (Stock-Hijack & Donor)"
            } else {
                "Universal Recovery Converter (Stock Hijack & Donor)"
            },
            donor_rect.x + 14.0 * dp,
            donor_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let rt_rec = &app.recovery_tools_ui;
        let engine_lbl = if rt_rec.recovery_engine_mode.is_empty() {
            if app.language == Language::De {
                "Stock-Hijack / Donor-Bridge (auto)"
            } else {
                "Stock Hijack / Donor Bridge (auto)"
            }
        } else {
            rt_rec.recovery_engine_mode.as_str()
        };
        let touch_lbl = if rt_rec.touch_hydration_status.is_empty() {
            "Native / DLKM Loaded / KeyNav Fallback"
        } else {
            rt_rec.touch_hydration_status.as_str()
        };
        let fbe_lbl = match rt_rec.fbe_status {
            Some(true) => "FBE UNLOCKED (Live-Vendor Borrow)".to_string(),
            Some(false) if !rt_rec.fbe_reason.is_empty() => {
                format!("FBE LOCKED ({})", rt_rec.fbe_reason)
            }
            _ => "FBE LOCKED (Live-Vendor Borrow ready)".to_string(),
        };
        let dlines = [
            "Containers        : recovery.img · boot.img · vendor_boot v4".to_string(),
            format!("Engine Mode       : {engine_lbl}"),
            format!("Touch Hydration   : {touch_lbl}"),
            format!("FBE Status        : {fbe_lbl}"),
            "CLI               : aura recovery inspect|convert|probe-dlkm".to_string(),
        ];
        let mut dy = donor_rect.y + 38.0 * dp;
        for line in dlines {
            dl.draw_text(
                &truncate_to_width(
                    &line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                donor_rect.x + 14.0 * dp,
                dy,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            dy += 18.0 * dp;
        }
        if let CapabilityAvailability::Unavailable { badge, .. } = rec_flash_av {
            draw_disabled_carbon_button(
                dl,
                Rect::new(
                    donor_rect.x + 14.0 * dp,
                    donor_rect.y + 134.0 * dp,
                    (cw - 28.0 * dp).min(300.0 * dp),
                    (32.0 * dp).round(),
                ),
                if app.language == Language::De {
                    "Live-Flash / Recovery-Boot"
                } else {
                    "Live Flash / Custom Recovery Boot"
                },
                badge,
                CapabilityId::RecoveryLiveFlash,
                pal,
                dp,
                ss_alpha,
                clip,
                hits,
            );
        }
    }
    y += donor_h + 12.0 * dp;

    // 5. Dynamic Partitions / RO2RW & DFE card (aura-super, ANI-DFE-RO2RW clean-room).
    let super_h = (136.0 * dp).round();
    let super_rect = Rect::new(x0, y, cw, super_h);
    if ss_alpha > 0.01 && is_visible(super_rect, clip) {
        dl.fill_rect(super_rect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(super_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(super_rect.x, super_rect.y, (3.0 * dp).round(), super_rect.h),
            alpha_scale(pal.support_warning, ss_alpha),
        );
        dl.draw_text(
            if app.language == Language::De {
                "Dynamische Partitionen · RO2RW & DFE (aura-super)"
            } else {
                "Dynamic Partitions · RO2RW & DFE (aura-super)"
            },
            super_rect.x + 14.0 * dp,
            super_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let slines = [
            "Engine            : Pure-Rust liblp v10.0–10.2 parser/writer",
            "Output Default    : Build Only (verifiable super_rw.img)",
            "Direct Flash Gate : Backup SHA-256 + Unmount + Physical Gate",
            "DFE Modes         : DFE Only | RO2RW Only | DFE + RO2RW (opt-in)",
            "CLI               : aura super inspect|ro2rw|dfe|backup|restore",
        ];
        let mut sy = super_rect.y + 38.0 * dp;
        for line in slines {
            dl.draw_text(
                &truncate_to_width(
                    line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                super_rect.x + 14.0 * dp,
                sy,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            sy += 18.0 * dp;
        }
    }
    y += super_h + 12.0 * dp;

    // 6. Wave 7 Recovery Superpowers (Broken-Screen Rescue, Medic Mode & Blackbox Flight Recorder)
    let rtools = &app.recovery_tools_ui;
    let wave7_cards = [
        (
            "Broken-Screen Rescue (ARSK Live Mirror)",
            pal.support_info,
            [
                if rtools.rescue_stream_status.is_empty() {
                    "Stream : Tap Probe below to verify ARSK mirror readiness".to_string()
                } else {
                    format!("Stream : {}", rtools.rescue_stream_status)
                },
                "Auth   : Paired Ed25519 key or loopback Bearer token".to_string(),
                "CLI    : aura rescue-stream status".to_string(),
            ],
        ),
        (
            "Phone-to-Phone Medic Mode (USB-OTG Host)",
            pal.support_warning,
            [
                if rtools.medic_probe_status.is_empty() {
                    "Host   : Tap Probe below to check /dev/bus/usb".to_string()
                } else {
                    format!("Host   : {}", rtools.medic_probe_status)
                },
                "Guard  : PhysicalInputGate required before write/switch".to_string(),
                "CLI    : aura medic probe".to_string(),
            ],
        ),
        (
            "Blackbox Flight Recorder (Crash Timeline)",
            pal.support_error,
            [
                if rtools.blackbox_event_count > 0 {
                    format!(
                        "Events : {} scrubbed event(s) loaded",
                        rtools.blackbox_event_count
                    )
                } else {
                    "Sources: pstore / last_kmsg + audit.jsonl correlation".to_string()
                },
                rtools.blackbox_summary.first().cloned().unwrap_or_else(|| {
                    "Privacy: Deterministic scrubber (IMEI/IP/MAC/Serial)".to_string()
                }),
                "CLI    : aura blackbox timeline|export".to_string(),
            ],
        ),
    ];
    for (title, accent, lines) in wave7_cards {
        let ch = (104.0 * dp).round();
        let rect = Rect::new(x0, y, cw, ch);
        if ss_alpha > 0.01 && is_visible(rect, clip) {
            dl.fill_rect(rect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.fill_rect(
                Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                alpha_scale(accent, ss_alpha),
            );
            dl.draw_text(
                title,
                rect.x + 14.0 * dp,
                rect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (13.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let mut ly = rect.y + 38.0 * dp;
            for line in &lines {
                dl.draw_text(
                    &truncate_to_width(
                        line,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 18.0 * dp;
            }
        }
        y += ch + 10.0 * dp;
    }
    if ss_alpha > 0.01 {
        let bgap = (8.0 * dp).round();
        let bw = ((cw - bgap) * 0.5).floor();
        let bh = (38.0 * dp).round();
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, bw, bh),
            if app.language == Language::De {
                "Blackbox lesen"
            } else {
                "Read Blackbox"
            },
            CarbonIcon::Terminal,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::BlackboxRefresh,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + bw + bgap, y, bw, bh),
            if app.language == Language::De {
                "Recovery/Medic prüfen"
            } else {
                "Probe Recovery/Medic"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::RecoveryToolsRefresh,
        );
        y += bh + 12.0 * dp;
    }

    // Native Recovery Operations (FBE Decryption, Wipe & Format Data, Flash ZIP)
    // Shown strictly inside Native Recovery so booted-Android layouts stay unchanged.
    if ss_alpha > 0.01 && app.root_schema.context == ExecutionContext::CustomRecovery {
        let is_de = app.language == Language::De;
        let rec_ui = &app.recovery_tools_ui;
        let bgap = (8.0 * dp).round();
        let half_w = ((cw - bgap) * 0.5).floor();
        let bh = (38.0 * dp).round();

        // A) FBE /data Decryption card
        let fbe_h = (116.0 * dp).round();
        let fbe_card = Rect::new(x0, y, cw, fbe_h);
        if is_visible(fbe_card, clip) {
            let unlocked = rec_ui.fbe_status == Some(true);
            let (tbg, tfg) = badge_colors(
                if unlocked {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
                pal,
            );
            dl.fill_rect(fbe_card, alpha_scale(card_bg, ss_alpha));
            dl.fill_rect(
                Rect::new(fbe_card.x, fbe_card.y, (3.0 * dp).round(), fbe_card.h),
                alpha_scale(tfg, ss_alpha),
            );
            dl.draw_text(
                if is_de {
                    "FBE-Entschlüsselung (/data)"
                } else {
                    "FBE Decryption (/data)"
                },
                fbe_card.x + 14.0 * dp,
                fbe_card.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let tag = if unlocked { "DECRYPTED" } else { "LOCKED" };
            let tw = (86.0 * dp).round();
            draw_carbon_tag(
                dl,
                Rect::new(
                    fbe_card.x + fbe_card.w - tw - 14.0 * dp,
                    fbe_card.y + 12.0 * dp,
                    tw,
                    (20.0 * dp).round(),
                ),
                tag,
                alpha_scale(tbg, ss_alpha),
                alpha_scale(tfg, ss_alpha),
                dp,
            );
            let fbe_note = if rec_ui.fbe_reason.is_empty() {
                if is_de {
                    "PIN/Passwort via Live-Vendor-Borrow eingeben"
                } else {
                    "Enter lockscreen PIN/password via Live-Vendor Borrow"
                }
            } else {
                rec_ui.fbe_reason.as_str()
            };
            dl.draw_text(
                &truncate_to_width(
                    fbe_note,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                fbe_card.x + 14.0 * dp,
                fbe_card.y + 38.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(
                    fbe_card.x + 14.0 * dp,
                    fbe_card.y + 66.0 * dp,
                    half_w - 14.0 * dp,
                    bh,
                ),
                if is_de {
                    "PIN / Passwort eingeben"
                } else {
                    "Enter PIN / Password"
                },
                CarbonIcon::Shield,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryOpenFbePin,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(
                    fbe_card.x + half_w + bgap,
                    fbe_card.y + 66.0 * dp,
                    half_w - 14.0 * dp,
                    bh,
                ),
                if is_de {
                    "Jetzt entschlüsseln"
                } else {
                    "Decrypt /data"
                },
                CarbonIcon::Checkmark,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoverySubmitFbePin,
            );
        }
        y += fbe_h + 12.0 * dp;

        // B) Wipe & Format Data card (with 2-step confirmation for Factory Reset / Format Data)
        let has_confirm = rec_ui.pending_destructive_confirm.is_some();
        let wipe_h = if has_confirm {
            (204.0 * dp).round()
        } else {
            (148.0 * dp).round()
        };
        let wipe_card = Rect::new(x0, y, cw, wipe_h);
        if is_visible(wipe_card, clip) {
            dl.fill_rect(wipe_card, alpha_scale(card_bg, ss_alpha));
            dl.fill_rect(
                Rect::new(wipe_card.x, wipe_card.y, (3.0 * dp).round(), wipe_card.h),
                alpha_scale(pal.button_danger, ss_alpha),
            );
            dl.draw_text(
                if is_de {
                    "Wipe & Formatieren"
                } else {
                    "Wipe & Format Data"
                },
                wipe_card.x + 14.0 * dp,
                wipe_card.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let inner_w = ((cw - 28.0 * dp - bgap) * 0.5).floor();
            let r1_y = wipe_card.y + 42.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(wipe_card.x + 14.0 * dp, r1_y, inner_w, bh),
                if is_de { "Cache leeren" } else { "Wipe Cache" },
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryWipeCache,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(wipe_card.x + 14.0 * dp + inner_w + bgap, r1_y, inner_w, bh),
                if is_de {
                    "Dalvik / ART leeren"
                } else {
                    "Wipe Dalvik / ART"
                },
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryWipeDalvik,
            );
            let r2_y = r1_y + bh + 8.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(wipe_card.x + 14.0 * dp, r2_y, inner_w, bh),
                if is_de {
                    "Werksreset (/data/media bleibt)"
                } else {
                    "Factory Reset (keep media)"
                },
                CarbonIcon::Warning,
                alpha_scale(pal.button_danger, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryRequestDestructive(
                    crate::suite_ui::RecoveryDestructiveOp::FactoryResetPreserveMedia,
                ),
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(wipe_card.x + 14.0 * dp + inner_w + bgap, r2_y, inner_w, bh),
                if is_de {
                    "Daten formatieren (FBE löschen)"
                } else {
                    "Format Data (erase FBE)"
                },
                CarbonIcon::Warning,
                alpha_scale(pal.button_danger, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryRequestDestructive(
                    crate::suite_ui::RecoveryDestructiveOp::FormatData,
                ),
            );
            if let Some(pending) = rec_ui.pending_destructive_confirm {
                let r3_y = r2_y + bh + 12.0 * dp;
                let confirm_lbl = match (pending, is_de) {
                    (crate::suite_ui::RecoveryDestructiveOp::FactoryResetPreserveMedia, true) => {
                        "BESTÄTIGEN: Werksreset"
                    }
                    (crate::suite_ui::RecoveryDestructiveOp::FactoryResetPreserveMedia, false) => {
                        "CONFIRM: Factory Reset"
                    }
                    (crate::suite_ui::RecoveryDestructiveOp::FormatData, true) => {
                        "BESTÄTIGEN: Format Data"
                    }
                    (crate::suite_ui::RecoveryDestructiveOp::FormatData, false) => {
                        "CONFIRM: Format Data"
                    }
                };
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(wipe_card.x + 14.0 * dp, r3_y, inner_w, bh),
                    confirm_lbl,
                    CarbonIcon::Checkmark,
                    alpha_scale(pal.button_danger, ss_alpha),
                    alpha_scale(pal.layer_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::RecoveryConfirmDestructive,
                );
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(wipe_card.x + 14.0 * dp + inner_w + bgap, r3_y, inner_w, bh),
                    if is_de { "Abbrechen" } else { "Cancel" },
                    CarbonIcon::Exit,
                    alpha_scale(pal.button_secondary, ss_alpha),
                    alpha_scale(pal.layer_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::RecoveryCancelDestructive,
                );
            }
        }
        y += wipe_h + 12.0 * dp;

        // C) Flash ZIP card (OTA / DIOS / Legacy update-binary / AURA ZIPs)
        let zip_rows = rec_ui.available_zips.len().min(6);
        let log_rows = rec_ui.last_op_log.len().min(4);
        let flash_h = (108.0 * dp
            + (zip_rows as f32) * 40.0 * dp
            + if rec_ui.last_op_status.is_empty() {
                0.0
            } else {
                24.0 * dp
            }
            + (log_rows as f32) * 16.0 * dp)
            .round();
        let flash_card = Rect::new(x0, y, cw, flash_h);
        if is_visible(flash_card, clip) {
            dl.fill_rect(flash_card, alpha_scale(card_bg, ss_alpha));
            dl.fill_rect(
                Rect::new(flash_card.x, flash_card.y, (3.0 * dp).round(), flash_card.h),
                alpha_scale(pal.interactive, ss_alpha),
            );
            dl.draw_text(
                if is_de {
                    "ZIP / OTA flashen"
                } else {
                    "Flash ZIP / OTA"
                },
                flash_card.x + 14.0 * dp,
                flash_card.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let inner_w = ((cw - 28.0 * dp - bgap) * 0.5).floor();
            let mut cy = flash_card.y + 42.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(flash_card.x + 14.0 * dp, cy, inner_w, bh),
                if is_de {
                    "Speicher nach ZIPs scannen"
                } else {
                    "Scan Storage for ZIPs"
                },
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryScanZips,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(flash_card.x + 14.0 * dp + inner_w + bgap, cy, inner_w, bh),
                if is_de {
                    "Ausgewählte ZIP flashen"
                } else {
                    "Flash Selected ZIP"
                },
                CarbonIcon::Install,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RecoveryFlashSelectedZip,
            );
            cy += bh + 10.0 * dp;
            for (idx, item) in rec_ui.available_zips.iter().take(6).enumerate() {
                let row_r = Rect::new(
                    flash_card.x + 14.0 * dp,
                    cy,
                    cw - 28.0 * dp,
                    (34.0 * dp).round(),
                );
                let selected = rec_ui.selected_zip_idx == Some(idx);
                dl.fill_rect(
                    row_r,
                    alpha_scale(
                        if selected {
                            pal.layer_selected
                        } else {
                            pal.layer_02
                        },
                        ss_alpha,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &format!("[{}] {} — {}", item.kind_badge, item.filename, item.summary),
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        row_r.w - 16.0 * dp,
                    ),
                    row_r.x + 8.0 * dp,
                    row_r.y + 10.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                hits.push((row_r, UiAction::RecoverySelectZip(idx)));
                cy += 40.0 * dp;
            }
            if !rec_ui.last_op_status.is_empty() {
                dl.draw_text(
                    &truncate_to_width(
                        &rec_ui.last_op_status,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    flash_card.x + 14.0 * dp,
                    cy,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                cy += 22.0 * dp;
            }
            for line in rec_ui.last_op_log.iter().rev().take(4).rev() {
                dl.draw_text(
                    &truncate_to_width(
                        line,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    flash_card.x + 14.0 * dp,
                    cy,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                cy += 16.0 * dp;
            }
        }
        y += flash_h + 12.0 * dp;
    }

    y += 14.0 * dp;

    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_security_and_hardware(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let x0 = vp.x + pad;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::SecurityAndHardware,
        x0,
        y,
        cw,
        "AURA SENTINEL · HARDWARE & SECURITY",
        if app.language == Language::De {
            "Sicherheit & Hardware"
        } else {
            "Security & Hardware"
        },
        "Bypass charging, Zero-VPN early-boot firewall, USB data killswitch & stealth Duress Boot.",
        pal,
        dp,
        ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);
    y += 8.0 * dp;

    let sec = &app.security_hw_ui;
    if let Some(msg) = &sec.last_message
        && ss_alpha > 0.01
    {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            msg,
            pal.link_primary,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 8.0 * dp;
    }

    let bypass_line = match &sec.bypass_node {
        Some(n) => format!(
            "Node  : {n} ({})",
            if sec.bypass_enabled { "ON" } else { "OFF" }
        ),
        None if sec.live_probed => "Node  : UNSUPPORTED ON DEVICE (no sysfs bypass node)".into(),
        None => "Node  : Tap Refresh to probe charging bypass sysfs".into(),
    };
    let fw_line = format!(
        "State : {} · VPN Slot 0% used",
        if sec.firewall_active {
            "RULES APPLIED"
        } else {
            "STANDBY"
        }
    );
    let usb_line = format!(
        "State : {} (auto-disabled in Recovery)",
        if sec.usb_lockdown_active {
            "LOCKED"
        } else {
            "UNLOCKED"
        }
    );
    let ghost_line = sec
        .ghost_last_summary
        .clone()
        .unwrap_or_else(|| "Tap Scan to audit /proc/self/mountinfo via aurad".into());

    struct SecCard<'a> {
        title: &'a str,
        accent: Rgba,
        lines: [String; 2],
        cap: Option<CapabilityId>,
        btn: Option<(&'a str, UiAction)>,
    }
    let cards = [
        SecCard {
            title: "Hardware Bypass-Charging",
            accent: pal.support_success,
            lines: [
                bypass_line,
                "Modes : Manual | Smart Limit (80%/75%) | Auto Dock/Desktop".into(),
            ],
            cap: None,
            btn: Some((
                if sec.bypass_enabled {
                    "Bypass: ON"
                } else {
                    "Toggle Bypass"
                },
                UiAction::SentinelToggleBypass,
            )),
        },
        SecCard {
            title: "Second-0 Early-Boot Firewall",
            accent: pal.support_info,
            lines: ["Backend  : nftables (iptables fallback)".into(), fw_line],
            cap: Some(CapabilityId::EarlyBootFirewall),
            btn: Some(("Apply Firewall", UiAction::SentinelApplyFirewall)),
        },
        SecCard {
            title: "USB Port Lockdown (Juice-Jacking Guard)",
            accent: pal.support_warning,
            lines: [
                usb_line,
                "Behavior : Cuts USB data lines while locked; PD/QC charges".into(),
            ],
            cap: None,
            btn: Some((
                if sec.usb_lockdown_active {
                    "Unlock USB"
                } else {
                    "Lock USB"
                },
                UiAction::SentinelToggleUsbLockdown,
            )),
        },
        SecCard {
            title: "AURA Ghost Namespace Audit",
            accent: pal.link_primary,
            lines: [ghost_line, format!("Findings : {}", sec.ghost_leak_count)],
            cap: None,
            btn: Some(("Run Ghost Scan", UiAction::GhostRunScan)),
        },
        SecCard {
            title: "Hardware Duress Boot (Stealth Clean Slot)",
            accent: pal.support_error,
            lines: [
                "Action : Secret key combo boots clean Slot A; hides work/LUKS2".into(),
                "Guard  : Requires PhysicalInputGate confirmation + audit log".into(),
            ],
            cap: Some(CapabilityId::HardwareDuressBoot),
            btn: None,
        },
    ];

    for SecCard {
        title,
        accent,
        lines,
        cap: maybe_cap,
        btn: action_btn,
    } in cards
    {
        let disabled_badge = maybe_cap.and_then(|c| app.capability_availability(c).badge());
        let is_disabled = disabled_badge.is_some();
        let has_btn = !is_disabled && action_btn.is_some();
        let ch = if is_disabled {
            (108.0 * dp).round()
        } else if has_btn {
            (126.0 * dp).round()
        } else {
            (92.0 * dp).round()
        };
        let rect = Rect::new(x0, y, cw, ch);
        if ss_alpha > 0.01 && is_visible(rect, clip) {
            dl.fill_rect(
                rect,
                alpha_scale(
                    if is_disabled {
                        pal.surface_disabled
                    } else {
                        card_bg
                    },
                    ss_alpha,
                ),
            );
            dl.stroke_rect(
                rect,
                1.0,
                alpha_scale(
                    if is_disabled {
                        pal.border_disabled
                    } else {
                        pal.border_subtle
                    },
                    ss_alpha,
                ),
            );
            dl.fill_rect(
                Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        accent
                    },
                    ss_alpha,
                ),
            );
            let title_reserve = if is_disabled { 110.0 * dp } else { 28.0 * dp };
            dl.draw_text(
                &truncate_to_width(
                    title,
                    FontFace::PlexSansMedium,
                    (13.5 * dp).round(),
                    (cw - title_reserve).max(80.0),
                ),
                rect.x + 14.0 * dp,
                rect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (13.5 * dp).round(),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            if let Some(badge) = disabled_badge {
                let (bbg, bfg) = capability_badge_colors(badge, pal);
                let bw =
                    (measure_text(badge.label(), FontFace::PlexMonoRegular, (9.5 * dp).round())
                        + 14.0 * dp)
                        .max(76.0 * dp);
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rect.x + rect.w - bw - 12.0 * dp,
                        rect.y + 10.0 * dp,
                        bw,
                        (20.0 * dp).round(),
                    ),
                    badge.label(),
                    alpha_scale(bbg, ss_alpha),
                    alpha_scale(bfg, ss_alpha),
                    dp,
                );
            }
            let mut ly = rect.y + 38.0 * dp;
            for line in &lines {
                dl.draw_text(
                    &truncate_to_width(
                        line,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(
                        if is_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_secondary
                        },
                        ss_alpha,
                    ),
                );
                ly += 19.0 * dp;
            }
            if has_btn && let Some((btn_lbl, act)) = action_btn {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(
                        rect.x + 14.0 * dp,
                        rect.y + 82.0 * dp,
                        (cw - 28.0 * dp).min(240.0 * dp),
                        (32.0 * dp).round(),
                    ),
                    btn_lbl,
                    CarbonIcon::Shield,
                    alpha_scale(pal.button_secondary, ss_alpha),
                    alpha_scale(pal.layer_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    act,
                );
            }
            if let (Some(cap_id), Some(badge)) = (maybe_cap, disabled_badge)
                && let Some(reason) = app.capability_availability(cap_id).reason(app.language)
            {
                let _ = badge;
                dl.draw_text(
                    &truncate_to_width(
                        reason,
                        FontFace::PlexSansRegular,
                        (10.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    rect.y + 80.0 * dp,
                    FontFace::PlexSansRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_disabled, ss_alpha),
                );
                hits.push((
                    clip_rect(rect, clip),
                    UiAction::DisabledCapabilityTap {
                        capability: cap_id,
                        control_label: title.to_string(),
                    },
                ));
            }
        }
        y += ch + 10.0 * dp;
    }

    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, (cw).min(220.0 * dp), (36.0 * dp).round()),
            if app.language == Language::De {
                "Sensoren neu prüfen"
            } else {
                "Refresh Probes"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::SentinelRefresh,
        );
        y += (46.0 * dp).round();
    }

    y += 14.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_desk_instrument(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let state = &app.desk;
    let (ox, oy) = if state.oled_pixel_shift {
        let (dx, dy) = crate::desk_instrument::compute_pixel_shift(state.elapsed_secs);
        (dx as f32 * dp, dy as f32 * dp)
    } else {
        (0.0, 0.0)
    };
    let x0 = vp.x + pad + ox;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y + oy;
    let card_bg = card_surface(pal, app);
    let latest = state.buffer.latest();

    y = draw_page_header(
        dl,
        x0,
        y,
        cw,
        "AURA DESK INSTRUMENT · ALWAYS-ON / DOCK",
        "Desk Instrument",
        "OEM-/HyperOS-independent Dock telemetry with IBM Carbon oscilloscopes, Watt meter & OLED shift.",
        pal,
        dp,
        ss_alpha,
    );
    y += 8.0 * dp;

    // 1. Hero Clock & True Watt Meter
    let hero_h = if state.layout == crate::desk_instrument::DeskLayout::MinimalistClockWatt {
        (168.0 * dp).round()
    } else {
        (134.0 * dp).round()
    };
    let hero = Rect::new(x0, y, cw, hero_h);
    if ss_alpha > 0.01 && is_visible(hero, clip) {
        dl.fill_rect(hero, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(hero, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(hero.x, hero.y, (3.0 * dp).round(), hero.h),
            alpha_scale(
                if latest.charging {
                    pal.support_success
                } else {
                    pal.support_info
                },
                ss_alpha,
            ),
        );
        let clock_sz = if state.layout == crate::desk_instrument::DeskLayout::MinimalistClockWatt {
            (66.0 * dp).round()
        } else {
            (46.0 * dp).round()
        };
        dl.draw_text(
            &state.clock_hhmm,
            hero.x + 18.0 * dp,
            hero.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            clock_sz,
            alpha_scale(pal.text_primary, ss_alpha),
        );
        if !state.clock_date.is_empty() {
            dl.draw_text(
                &state.clock_date,
                hero.x + 20.0 * dp,
                hero.y
                    + if state.layout == crate::desk_instrument::DeskLayout::MinimalistClockWatt {
                        88.0 * dp
                    } else {
                        68.0 * dp
                    },
                FontFace::PlexSansRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
        }
        let watt_txt = crate::desk_instrument::format_watt_status(&latest);
        let watt_col = if latest.charging {
            pal.support_success
        } else if latest.full {
            pal.support_info
        } else {
            pal.text_primary
        };
        let ww = measure_text(&watt_txt, FontFace::PlexMonoRegular, (15.5 * dp).round());
        dl.draw_text(
            &watt_txt,
            hero.x + hero.w - ww - 18.0 * dp,
            hero.y + 22.0 * dp,
            FontFace::PlexMonoRegular,
            (15.5 * dp).round(),
            alpha_scale(watt_col, ss_alpha),
        );
        let elec_txt = format!(
            "{}% · {:.2} V · {} mA",
            latest.battery_pct, latest.voltage_v, latest.current_ma
        );
        let ew = measure_text(&elec_txt, FontFace::PlexMonoRegular, (10.5 * dp).round());
        dl.draw_text(
            &elec_txt,
            hero.x + hero.w - ew - 18.0 * dp,
            hero.y + 46.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let meta = format!(
            "Batt {:.1}°C · SoC {:.1}°C · ↓{} · ↑{}",
            latest.batt_temp_c,
            latest.soc_temp_c,
            crate::desk_instrument::format_net_rate(latest.net_down_kbps),
            crate::desk_instrument::format_net_rate(latest.net_up_kbps)
        );
        dl.draw_text(
            &truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                cw - 36.0 * dp,
            ),
            hero.x + 18.0 * dp,
            hero.y + hero_h - 28.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += hero_h + 10.0 * dp;

    // 2. Dual IBM Carbon Oscilloscopes with Y-axis scales (CPU % & Auto-Scaled Power W)
    if state.layout != crate::desk_instrument::DeskLayout::MinimalistClockWatt {
        let cpu_series = state.buffer.cpu_series();
        let watt_series = state.buffer.watt_series();
        let cpu_peak = cpu_series.iter().copied().fold(0.0f32, f32::max);
        let watt_max = crate::desk_instrument::compute_watt_scale_max(&watt_series);
        let scopes = [
            (
                "CPU CLUSTER LOAD (%)",
                cpu_series,
                100.0f32,
                "%",
                format!("{:.1}% · pk {:.0}%", latest.cpu_pct, cpu_peak),
                pal.link_primary,
            ),
            (
                "POWER / CHARGE TRACE (W)",
                watt_series,
                watt_max,
                "W",
                crate::desk_instrument::format_watt_status(&latest),
                if latest.charging {
                    pal.support_success
                } else {
                    pal.support_info
                },
            ),
        ];
        for (title, series, max_val, unit, readout, color) in scopes {
            let sh = if state.layout == crate::desk_instrument::DeskLayout::KineticArtStrip {
                (92.0 * dp).round()
            } else {
                (132.0 * dp).round()
            };
            let rect = Rect::new(x0, y, cw, sh);
            if ss_alpha > 0.01 && is_visible(rect, clip) {
                dl.fill_rect(rect, alpha_scale(card_bg, ss_alpha));
                dl.stroke_rect(rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                dl.draw_text(
                    title,
                    rect.x + 14.0 * dp,
                    rect.y + 10.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                let rw = measure_text(&readout, FontFace::PlexMonoRegular, (10.0 * dp).round());
                dl.draw_text(
                    &readout,
                    rect.x + rect.w - rw - 14.0 * dp,
                    rect.y + 10.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(color, ss_alpha),
                );
                let gutter = (44.0 * dp).round();
                let gx = rect.x + 12.0 * dp + gutter;
                let gy = rect.y + 34.0 * dp;
                let gw = (rect.w - gutter - 26.0 * dp).max(40.0);
                let gh = (rect.h - 50.0 * dp).max(28.0);
                let tick_vals = [max_val, max_val * 0.5, 0.0];
                for (step, tv) in tick_vals.iter().enumerate() {
                    let ly = gy + (gh * step as f32 / 2.0);
                    let lbl = if unit == "%" {
                        format!("{:.0}%", tv)
                    } else if (*tv - tv.round()).abs() < 0.05 {
                        format!("{:.0} W", tv)
                    } else {
                        format!("{:.1} W", tv)
                    };
                    let lw = measure_text(&lbl, FontFace::PlexMonoRegular, (9.0 * dp).round());
                    dl.draw_text(
                        &lbl,
                        gx - lw - 7.0 * dp,
                        ly - 5.0 * dp,
                        FontFace::PlexMonoRegular,
                        (9.0 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha * 0.9),
                    );
                    dl.stroke_line(
                        gx,
                        ly,
                        gx + gw,
                        ly,
                        1.0,
                        alpha_scale(pal.border_subtle, ss_alpha * 0.50),
                    );
                }
                if series.len() >= 2 {
                    let pts: Vec<(f32, f32)> = series
                        .iter()
                        .enumerate()
                        .map(|(i, v)| {
                            let px = gx + gw * (i as f32 / (series.len() - 1) as f32);
                            let norm = (*v / max_val).clamp(0.0, 1.0);
                            let py = gy + gh * (1.0 - norm);
                            (px, py)
                        })
                        .collect();
                    dl.stroke_polyline(
                        &pts,
                        false,
                        (2.0 * dp).max(1.0),
                        alpha_scale(color, ss_alpha),
                    );
                    if let Some(&(lx, ly)) = pts.last() {
                        dl.fill_circle(lx, ly, (3.2 * dp).max(2.0), alpha_scale(color, ss_alpha));
                    }
                } else {
                    let wait_lbl = if series.is_empty() {
                        "Sampling live kernel telemetry..."
                    } else {
                        "Collecting delta sample..."
                    };
                    let ww = measure_text(wait_lbl, FontFace::PlexMonoRegular, (9.5 * dp).round());
                    dl.draw_text(
                        wait_lbl,
                        gx + ((gw - ww) * 0.5).max(0.0),
                        gy + (gh * 0.5) - 5.0 * dp,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha * 0.8),
                    );
                }
            }
            y += sh + 10.0 * dp;
        }
    }

    // 3. Config & DreamService Bypass Card + Interactive Controls
    let ch = (132.0 * dp).round();
    let crect = Rect::new(x0, y, cw, ch);
    if ss_alpha > 0.01 && is_visible(crect, clip) {
        dl.fill_rect(crect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(crect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(crect.x, crect.y, (3.0 * dp).round(), crect.h),
            alpha_scale(pal.support_warning, ss_alpha),
        );
        dl.draw_text(
            "Unified Desk & Screensaver · DreamService Bypass",
            crect.x + 14.0 * dp,
            crect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let lines = [
            format!(
                "Layout / Saver    : {} · {}s idle",
                state.layout.label(),
                app.screensaver_timeout_sec.round() as u32
            ),
            format!("DreamService      : {}", state.dream_status_note),
            format!(
                "OLED Pixel-Shift  : {} (60s cycle, ±6 px)",
                if state.oled_pixel_shift { "ON" } else { "OFF" }
            ),
            format!(
                "Runtime Sessions  : {} Linux · {} PTY",
                state.active_linux_containers, state.active_pty_sessions
            ),
            "CLI               : aura desk start|stop|status|config".to_string(),
        ];
        let mut ly = crect.y + 38.0 * dp;
        for line in lines {
            dl.draw_text(
                &truncate_to_width(
                    &line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                crect.x + 14.0 * dp,
                ly,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            ly += 17.5 * dp;
        }
    }
    y += ch + 10.0 * dp;

    let btn_gap = (8.0 * dp).round();
    let btn_w = ((cw - btn_gap) * 0.5).floor();
    let btn_h = (40.0 * dp).round();
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, btn_w, btn_h),
            "Cycle Layout",
            CarbonIcon::Layers,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::CycleDeskLayout,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + btn_w + btn_gap, y, btn_w, btn_h),
            if state.dream_service_bypass {
                "Dream Bypass: ON"
            } else {
                "Dream Bypass: OFF"
            },
            CarbonIcon::Shield,
            alpha_scale(
                if state.dream_service_bypass {
                    pal.support_success
                } else {
                    pal.button_secondary
                },
                ss_alpha,
            ),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ToggleDreamServiceBypass,
        );
        y += btn_h + 8.0 * dp;
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, cw, btn_h),
            if app.language == Language::De {
                "Vollbild-Desk & Bildschirmschoner starten"
            } else {
                "Launch Fullscreen Desk & Screensaver"
            },
            CarbonIcon::Orbit,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::PreviewScreensaver,
        );
    }
    y += btn_h + 24.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_files(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let x0 = vp.x + pad;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);
    let raw_write_av = app.capability_availability(CapabilityId::RawBlockWriteAndErofsRw);

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::Files,
        x0,
        y,
        cw,
        "AURA FILES · ALL-PARTITION VFS",
        app.strings().nav_files,
        "5 storage worlds, EROFS/SELinux/FBE guards, Transfer Queue & 1-Tap SFTP/WebDAV.",
        pal,
        dp,
        ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);
    y += 8.0 * dp;

    // Carbon 2-tab sub-bar: Storage Worlds | Cloud Backup
    let subtabs = [
        (app.strings().files_tab_worlds, FilesSubtab::StorageWorlds),
        (app.strings().files_tab_backup, FilesSubtab::CloudBackup),
    ];
    let st_w = (cw / 2.0).floor();
    let st_h = (34.0 * dp).round();
    for (idx, (label, target)) in subtabs.iter().enumerate() {
        let tr = Rect::new(x0 + idx as f32 * st_w, y, st_w - 2.0 * dp, st_h);
        if ss_alpha > 0.01 && is_visible(tr, clip) {
            let active = app.files_subtab == *target;
            dl.fill_rect(
                tr,
                alpha_scale(if active { pal.layer_02 } else { pal.layer_01 }, ss_alpha),
            );
            if active {
                dl.fill_rect(
                    Rect::new(tr.x, tr.y + tr.h - 2.0 * dp, tr.w, 2.0 * dp),
                    alpha_scale(pal.link_primary, ss_alpha),
                );
            }
            dl.draw_text(
                &truncate_to_width(
                    label,
                    FontFace::PlexSansMedium,
                    (11.5 * dp).round(),
                    tr.w - 14.0 * dp,
                ),
                tr.x + 12.0 * dp,
                tr.y + 10.0 * dp,
                FontFace::PlexSansMedium,
                (11.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_primary
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(tr, clip), UiAction::SetFilesSubtab(*target)));
        }
    }
    y += st_h + 12.0 * dp;

    if app.files_subtab == FilesSubtab::CloudBackup {
        return render_cloud_backup(
            dl, app, pal, x0, y, cw, scroll_y, vp.y, card_bg, dp, clip, ss_alpha, hits,
        );
    }

    let fui = &app.files_ui;
    if let Some(err) = &fui.last_error
        && ss_alpha > 0.01
    {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            err,
            pal.support_warning,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 8.0 * dp;
    }

    // 5-World interactive selector bar (User | Android | System | Linux | Remote)
    let wgap = (2.0 * dp).round();
    let ww = ((cw - wgap * 4.0) / 5.0).floor();
    let wh = (30.0 * dp).round();
    for (idx, world) in crate::files_ui::FilesWorld::ALL.iter().enumerate() {
        let wr = Rect::new(x0 + idx as f32 * (ww + wgap), y, ww, wh);
        if ss_alpha > 0.01 && is_visible(wr, clip) {
            let active = fui.active_world == *world;
            dl.fill_rect(
                wr,
                alpha_scale(
                    if active {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    ss_alpha,
                ),
            );
            let lbl = world.label();
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (10.0 * dp).round());
            dl.draw_text(
                lbl,
                wr.x + ((wr.w - lw) * 0.5).max(4.0),
                wr.y + 9.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(wr, clip), UiAction::FilesSelectWorld(*world)));
        }
    }
    y += wh + 8.0 * dp;

    // Toolbar: Up | Sync | 1-Tap Server toggle
    let tbgap = (6.0 * dp).round();
    let tbw = ((cw - tbgap * 2.0) / 3.0).floor();
    let tbh = (32.0 * dp).round();
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, tbw, tbh),
            "↑ Up",
            CarbonIcon::ArrowRight,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::FilesGoUp,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + tbw + tbgap, y, tbw, tbh),
            if app.language == Language::De {
                "Laden"
            } else {
                "Sync"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::FilesRefresh,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + (tbw + tbgap) * 2.0, y, tbw, tbh),
            if fui.one_tap_server_running {
                "1-Tap: ON"
            } else {
                "1-Tap: OFF"
            },
            CarbonIcon::Shield,
            alpha_scale(
                if fui.one_tap_server_running {
                    pal.support_success
                } else {
                    pal.layer_02
                },
                ss_alpha,
            ),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(
                if fui.one_tap_server_running {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
            dp,
            clip,
            hits,
            UiAction::FilesToggleOneTapServer,
        );
    }
    y += tbh + 6.0 * dp;

    // Breadcrumb & 1-Tap address strip
    let crumb_h = (28.0 * dp).round();
    let crumb_r = Rect::new(x0, y, cw, crumb_h);
    if ss_alpha > 0.01 && is_visible(crumb_r, clip) {
        dl.fill_rect(crumb_r, alpha_scale(pal.layer_01, ss_alpha));
        dl.stroke_rect(crumb_r, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        let txt = if let Some(addr) = &fui.one_tap_server_addr {
            format!("{} · HTTP {addr}", fui.current_uri)
        } else {
            fui.current_uri.clone()
        };
        dl.draw_text(
            &truncate_to_width(
                &txt,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                cw - 20.0 * dp,
            ),
            crumb_r.x + 10.0 * dp,
            crumb_r.y + 8.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.link_primary, ss_alpha),
        );
    }
    y += crumb_h + 6.0 * dp;

    // Inline preview / container inspector drawer
    if let Some(prev) = &fui.preview {
        let lines_to_show = prev
            .container_entries
            .iter()
            .chain(prev.text_lines.iter())
            .take(12)
            .collect::<Vec<_>>();
        let ph = (74.0 * dp + (lines_to_show.len() as f32) * 15.0 * dp).round();
        let pr = Rect::new(x0, y, cw, ph);
        if ss_alpha > 0.01 && is_visible(pr, clip) {
            dl.fill_rect(pr, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(pr, 1.0, alpha_scale(pal.link_primary, ss_alpha));
            dl.fill_rect(
                Rect::new(pr.x, pr.y, (3.0 * dp).round(), pr.h),
                alpha_scale(pal.link_primary, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    &format!("{} · {} B · {}", prev.viewer_kind, prev.byte_len, prev.uri),
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 104.0 * dp,
                ),
                pr.x + 12.0 * dp,
                pr.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(
                    pr.x + pr.w - 84.0 * dp,
                    pr.y + 6.0 * dp,
                    74.0 * dp,
                    24.0 * dp,
                ),
                "Close",
                CarbonIcon::Exit,
                alpha_scale(pal.layer_02, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_primary, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::FilesClosePreview,
            );
            let mut ly = pr.y + 36.0 * dp;
            for line in lines_to_show {
                dl.draw_text(
                    &truncate_to_width(
                        line,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        cw - 24.0 * dp,
                    ),
                    pr.x + 12.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 15.0 * dp;
            }
        }
        y += ph + 8.0 * dp;
    }

    // Live directory entries
    if fui.entries.is_empty() {
        let msg = if !fui.live_loaded {
            "Tap Sync to load live entries from aurad (LinuxVfsProvider)."
        } else {
            "Empty directory or remote world — select another storage world."
        };
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            msg,
            pal.support_info,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 8.0 * dp;
    } else {
        let rh = (44.0 * dp).round();
        for (idx, entry) in fui.entries.iter().take(36).enumerate() {
            let rr = Rect::new(x0, y, cw, rh);
            if ss_alpha > 0.01 && is_visible(rr, clip) {
                let selected = fui.selected_idx == Some(idx);
                dl.fill_rect(
                    rr,
                    alpha_scale(
                        if selected {
                            pal.layer_selected
                        } else {
                            card_bg
                        },
                        ss_alpha,
                    ),
                );
                dl.stroke_rect(rr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                dl.fill_rect(
                    Rect::new(rr.x, rr.y, (3.0 * dp).round(), rr.h),
                    alpha_scale(
                        if entry.is_dir {
                            pal.link_primary
                        } else {
                            pal.border_subtle
                        },
                        ss_alpha,
                    ),
                );
                let title = if entry.is_dir {
                    format!("{}/", entry.name)
                } else {
                    entry.name.clone()
                };
                dl.draw_text(
                    &truncate_to_width(
                        &title,
                        FontFace::PlexSansMedium,
                        (12.0 * dp).round(),
                        cw - 120.0 * dp,
                    ),
                    rr.x + 12.0 * dp,
                    rr.y + 8.0 * dp,
                    FontFace::PlexSansMedium,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let meta = format!(
                    "{} · {} B{}",
                    entry.mode_octal,
                    entry.size_bytes,
                    entry
                        .selinux_ctx
                        .as_deref()
                        .map(|c| format!(" · {c}"))
                        .unwrap_or_default()
                );
                dl.draw_text(
                    &truncate_to_width(
                        &meta,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        cw - 24.0 * dp,
                    ),
                    rr.x + 12.0 * dp,
                    rr.y + 26.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                hits.push((clip_rect(rr, clip), UiAction::FilesOpenEntry(idx)));
            }
            y += rh + 2.0 * dp;
        }
        y += 6.0 * dp;
    }

    // File Action row (Copy | Paste | Delete)
    if ss_alpha > 0.01 {
        let abw = ((cw - tbgap * 2.0) / 3.0).floor();
        let abh = (32.0 * dp).round();
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, abw, abh),
            "Copy",
            CarbonIcon::Folder,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::FilesCopySelected,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + abw + tbgap, y, abw, abh),
            "Paste",
            CarbonIcon::ArrowRight,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::FilesPaste,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0 + (abw + tbgap) * 2.0, y, abw, abh),
            "Delete",
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::FilesDeleteSelected,
        );
        y += abh + 8.0 * dp;
    }

    if let CapabilityAvailability::Unavailable { badge, .. } = raw_write_av {
        draw_disabled_carbon_button(
            dl,
            Rect::new(x0, y, cw.min(340.0 * dp), (38.0 * dp).round()),
            if app.language == Language::De {
                "Raw-Blockdevice-Write / Restore"
            } else {
                "Raw Block-Device Write / Restore"
            },
            badge,
            CapabilityId::RawBlockWriteAndErofsRw,
            pal,
            dp,
            ss_alpha,
            clip,
            hits,
        );
        y += (48.0 * dp).round();
    }

    let gh = (88.0 * dp).round();
    let grect = Rect::new(x0, y, cw, gh);
    if ss_alpha > 0.01 && is_visible(grect, clip) {
        dl.fill_rect(grect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(grect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(grect.x, grect.y, (3.0 * dp).round(), grect.h),
            alpha_scale(pal.support_warning, ss_alpha),
        );
        dl.draw_text(
            "Guards: EROFS · SELinux xattr · FBE · RO Lock",
            grect.x + 14.0 * dp,
            grect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        dl.draw_text(
            "CLI: aura fs ls|inspect <uri>",
            grect.x + 14.0 * dp,
            grect.y + 42.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += gh + 24.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_cloud_backup(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    mut y: f32,
    cw: f32,
    scroll_y: f32,
    vp_y: f32,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
    ss_alpha: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let s = app.strings();
    let cb = &app.cloud_backup;
    let de = app.language == Language::De;
    let gap = (8.0 * dp).round();

    // Mode switch: Create Backup | Restore
    let mw = ((cw - gap) * 0.5).floor();
    let mh = (36.0 * dp).round();
    for (idx, (label, mode)) in [
        (s.backup_mode_create, BackupUiMode::CreateWizard),
        (s.backup_mode_restore, BackupUiMode::RestoreWizard),
    ]
    .iter()
    .enumerate()
    {
        let r = Rect::new(x0 + idx as f32 * (mw + gap), y, mw, mh);
        let active = cb.mode == *mode;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            dl.stroke_rect(r, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.draw_text(
                label,
                r.x + 12.0 * dp,
                r.y + 11.0 * dp,
                FontFace::PlexSansMedium,
                (11.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetBackupUiMode(*mode)));
        }
    }
    y += mh + 12.0 * dp;

    if cb.mode == BackupUiMode::CreateWizard {
        // 3-step Carbon progress indicator
        let step_labels = if de {
            ["1 Ziel & Name", "2 Preset & Optionen", "3 Live & Verify"]
        } else {
            ["1 Target & Name", "2 Preset & Options", "3 Live & Verify"]
        };
        let sw = (cw / 3.0).floor();
        let sh = (28.0 * dp).round();
        for (idx, lbl) in step_labels.iter().enumerate() {
            let sr = Rect::new(x0 + idx as f32 * sw, y, sw - 2.0 * dp, sh);
            let active = cb.wizard_step.index() == idx;
            let done = cb.wizard_step.index() > idx;
            if ss_alpha > 0.01 && is_visible(sr, clip) {
                dl.fill_rect(
                    sr,
                    alpha_scale(if active { pal.layer_02 } else { pal.layer_01 }, ss_alpha),
                );
                let accent = if active {
                    pal.link_primary
                } else if done {
                    pal.support_success
                } else {
                    pal.border_subtle
                };
                dl.fill_rect(
                    Rect::new(sr.x, sr.y + sr.h - 2.0 * dp, sr.w, 2.0 * dp),
                    alpha_scale(accent, ss_alpha),
                );
                dl.draw_text(
                    &truncate_to_width(
                        lbl,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        sr.w - 8.0 * dp,
                    ),
                    sr.x + 6.0 * dp,
                    sr.y + 8.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(
                        if active || done {
                            pal.text_primary
                        } else {
                            pal.text_helper
                        },
                        ss_alpha,
                    ),
                );
            }
        }
        y += sh + 12.0 * dp;

        match cb.wizard_step {
            BackupWizardStep::TargetAndName => {
                let ch = (128.0 * dp).round();
                let cr = Rect::new(x0, y, cw, ch);
                if ss_alpha > 0.01 && is_visible(cr, clip) {
                    dl.fill_rect(cr, alpha_scale(card_bg, ss_alpha));
                    dl.stroke_rect(cr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                    dl.fill_rect(
                        Rect::new(cr.x, cr.y, (3.0 * dp).round(), cr.h),
                        alpha_scale(pal.link_primary, ss_alpha),
                    );
                    dl.draw_text(
                        if de {
                            "ZIEL & AUTO-NAME (0 BYTES ZWISCHENSPEICHER)"
                        } else {
                            "TARGET & AUTO-NAME (ZERO LOCAL SCRATCH)"
                        },
                        cr.x + 14.0 * dp,
                        cr.y + 12.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &format!("gdrive://{}/{}", cb.account_label, cb.auto_backup_name),
                        cr.x + 14.0 * dp,
                        cr.y + 34.0 * dp,
                        FontFace::PlexMonoRegular,
                        (12.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    dl.draw_text(
                        if de {
                            "FUSE-Bypass (/data/media/0) · Read-Only erlaubt unter LockedBootloaderGuard"
                        } else {
                            "FUSE bypass (/data/media/0) · Read-only allowed under LockedBootloaderGuard"
                        },
                        cr.x + 14.0 * dp,
                        cr.y + 58.0 * dp,
                        FontFace::PlexSansRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_secondary, ss_alpha),
                    );
                    let tag = if cb.account_connected {
                        "OAUTH2 DRIVE.FILE"
                    } else {
                        "BYO CLIENT-ID / MOCK"
                    };
                    let tw = measure_text(tag, FontFace::PlexMonoRegular, (9.5 * dp).round())
                        + 16.0 * dp;
                    draw_carbon_tag(
                        dl,
                        Rect::new(cr.x + 14.0 * dp, cr.y + 88.0 * dp, tw, (22.0 * dp).round()),
                        tag,
                        alpha_scale(pal.layer_02, ss_alpha),
                        alpha_scale(pal.link_primary, ss_alpha),
                        dp,
                    );
                }
                y += ch + 12.0 * dp;

                if cb.incomplete_resume_available {
                    let rb = Rect::new(x0, y, cw, (40.0 * dp).round());
                    if ss_alpha > 0.01 && is_visible(rb, clip) {
                        draw_carbon_button(
                            dl,
                            app,
                            rb,
                            if de {
                                "Unvollständigen Lauf fortsetzen (Resume)"
                            } else {
                                "Resume Incomplete Backup Run"
                            },
                            CarbonIcon::Shield,
                            alpha_scale(pal.support_warning, ss_alpha),
                            alpha_scale(pal.interactive_hover, ss_alpha),
                            alpha_scale(pal.text_on_color, ss_alpha),
                            dp,
                            clip,
                            hits,
                            UiAction::ResumeCloudBackup,
                        );
                    }
                    y += (48.0 * dp).round();
                }

                let next_r = Rect::new(x0, y, cw, (42.0 * dp).round());
                if ss_alpha > 0.01 && is_visible(next_r, clip) {
                    draw_carbon_button(
                        dl,
                        app,
                        next_r,
                        if de {
                            "Weiter: Preset & Optionen"
                        } else {
                            "Next: Preset & Options"
                        },
                        CarbonIcon::ChevronRight,
                        alpha_scale(pal.interactive, ss_alpha),
                        alpha_scale(pal.interactive_hover, ss_alpha),
                        alpha_scale(pal.text_on_color, ss_alpha),
                        dp,
                        clip,
                        hits,
                        UiAction::BackupWizardNext,
                    );
                }
                y += (50.0 * dp).round();
            }
            BackupWizardStep::PresetAndOptions => {
                for preset in CloudBackupPreset::ALL {
                    let pr = Rect::new(x0, y, cw, (62.0 * dp).round());
                    let active = cb.preset == preset;
                    if ss_alpha > 0.01 && is_visible(pr, clip) {
                        dl.fill_rect(pr, alpha_scale(card_bg, ss_alpha));
                        dl.stroke_rect(
                            pr,
                            1.0,
                            alpha_scale(
                                if active {
                                    pal.link_primary
                                } else {
                                    pal.border_subtle
                                },
                                ss_alpha,
                            ),
                        );
                        if active {
                            dl.fill_rect(
                                Rect::new(pr.x, pr.y, (3.0 * dp).round(), pr.h),
                                alpha_scale(pal.link_primary, ss_alpha),
                            );
                        }
                        dl.draw_text(
                            preset.label(app.language),
                            pr.x + 14.0 * dp,
                            pr.y + 12.0 * dp,
                            FontFace::PlexSansMedium,
                            (12.5 * dp).round(),
                            alpha_scale(pal.text_primary, ss_alpha),
                        );
                        dl.draw_text(
                            &truncate_to_width(
                                preset.description(app.language),
                                FontFace::PlexSansRegular,
                                (10.5 * dp).round(),
                                cw - 28.0 * dp,
                            ),
                            pr.x + 14.0 * dp,
                            pr.y + 34.0 * dp,
                            FontFace::PlexSansRegular,
                            (10.5 * dp).round(),
                            alpha_scale(pal.text_secondary, ss_alpha),
                        );
                        hits.push((clip_rect(pr, clip), UiAction::SetBackupPreset(preset)));
                    }
                    y += (70.0 * dp).round();
                }

                // Toggles: Hybrid / Zero-Knowledge Encryption / Sentinel Bypass-Charging
                let toggles = [
                    (
                        if de {
                            "Hybrid-Streaming (≥10 MiB 1:1 / <10 MiB .tar.lz4)"
                        } else {
                            "Hybrid Streaming (≥10 MiB 1:1 / <10 MiB .tar.lz4)"
                        },
                        cb.hybrid_mode,
                        UiAction::ToggleBackupHybridMode,
                    ),
                    (
                        if de {
                            "Zero-Knowledge (XChaCha20-Poly1305 + Argon2id)"
                        } else {
                            "Zero-Knowledge Encrypt (XChaCha20-Poly1305 + Argon2id)"
                        },
                        cb.encrypt_zero_knowledge,
                        UiAction::ToggleBackupEncrypt,
                    ),
                    (
                        if de {
                            "Sentinel Bypass-Charging (kühle Overnight-Uploads)"
                        } else {
                            "Sentinel Bypass-Charging (cool overnight uploads)"
                        },
                        cb.sentinel_bypass_charging,
                        UiAction::ToggleBackupBypassCharging,
                    ),
                ];
                for (lbl, on, act) in toggles {
                    let tr = Rect::new(x0, y, cw, (44.0 * dp).round());
                    if ss_alpha > 0.01 && is_visible(tr, clip) {
                        dl.fill_rect(tr, alpha_scale(card_bg, ss_alpha));
                        dl.stroke_rect(tr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                        dl.draw_text(
                            &truncate_to_width(
                                lbl,
                                FontFace::PlexSansRegular,
                                (11.0 * dp).round(),
                                cw - 82.0 * dp,
                            ),
                            tr.x + 12.0 * dp,
                            tr.y + 14.0 * dp,
                            FontFace::PlexSansRegular,
                            (11.0 * dp).round(),
                            alpha_scale(pal.text_primary, ss_alpha),
                        );
                        let badge = if on { "ON" } else { "OFF" };
                        let (bbg, bfg) = if on {
                            badge_colors(BadgeTone::Success, pal)
                        } else {
                            badge_colors(BadgeTone::Neutral, pal)
                        };
                        draw_carbon_tag(
                            dl,
                            Rect::new(
                                tr.x + tr.w - 56.0 * dp,
                                tr.y + 11.0 * dp,
                                (44.0 * dp).round(),
                                (22.0 * dp).round(),
                            ),
                            badge,
                            alpha_scale(bbg, ss_alpha),
                            alpha_scale(bfg, ss_alpha),
                            dp,
                        );
                        hits.push((clip_rect(tr, clip), act));
                    }
                    y += (52.0 * dp).round();
                }

                let bw = ((cw - gap) * 0.36).floor();
                let sw = cw - bw - gap;
                let back_r = Rect::new(x0, y, bw, (42.0 * dp).round());
                let start_r = Rect::new(x0 + bw + gap, y, sw, (42.0 * dp).round());
                if ss_alpha > 0.01 && is_visible(back_r, clip) {
                    draw_carbon_button(
                        dl,
                        app,
                        back_r,
                        if de { "Zurück" } else { "Back" },
                        CarbonIcon::Settings,
                        alpha_scale(pal.button_secondary, ss_alpha),
                        alpha_scale(pal.layer_hover, ss_alpha),
                        alpha_scale(pal.text_on_color, ss_alpha),
                        dp,
                        clip,
                        hits,
                        UiAction::BackupWizardPrev,
                    );
                    draw_carbon_button(
                        dl,
                        app,
                        start_r,
                        if de {
                            "Backup starten"
                        } else {
                            "Start Cloud Backup"
                        },
                        CarbonIcon::Shield,
                        alpha_scale(pal.interactive, ss_alpha),
                        alpha_scale(pal.interactive_hover, ss_alpha),
                        alpha_scale(pal.text_on_color, ss_alpha),
                        dp,
                        clip,
                        hits,
                        UiAction::StartCloudBackup,
                    );
                }
                y += (50.0 * dp).round();
            }
            BackupWizardStep::LiveProgress => {
                let ph = (156.0 * dp).round();
                let pr = Rect::new(x0, y, cw, ph);
                if ss_alpha > 0.01 && is_visible(pr, clip) {
                    let accent = if cb.verified_safe_to_unlock {
                        pal.support_success
                    } else {
                        pal.support_warning
                    };
                    dl.fill_rect(pr, alpha_scale(card_bg, ss_alpha));
                    dl.stroke_rect(pr, 1.0, alpha_scale(accent, ss_alpha));
                    dl.fill_rect(
                        Rect::new(pr.x, pr.y, (3.0 * dp).round(), pr.h),
                        alpha_scale(accent, ss_alpha),
                    );
                    let badge = if cb.verified_safe_to_unlock {
                        s.backup_verified_badge
                    } else {
                        s.backup_pending_badge
                    };
                    let (bbg, bfg) = badge_colors(
                        if cb.verified_safe_to_unlock {
                            BadgeTone::Success
                        } else {
                            BadgeTone::Warning
                        },
                        pal,
                    );
                    let tw = measure_text(badge, FontFace::PlexMonoRegular, (9.5 * dp).round())
                        + 16.0 * dp;
                    draw_carbon_tag(
                        dl,
                        Rect::new(pr.x + 14.0 * dp, pr.y + 12.0 * dp, tw, (22.0 * dp).round()),
                        badge,
                        alpha_scale(bbg, ss_alpha),
                        alpha_scale(bfg, ss_alpha),
                        dp,
                    );
                    dl.draw_text(
                        &format!(
                            "{} · {}% · {} bundles · {} direct",
                            cb.auto_backup_name,
                            cb.progress_pct,
                            cb.bundles_done,
                            cb.direct_files_done
                        ),
                        pr.x + 14.0 * dp,
                        pr.y + 44.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    // Progress bar
                    let bar_w = (cw - 28.0 * dp).max(80.0);
                    let bar_bg = Rect::new(pr.x + 14.0 * dp, pr.y + 70.0 * dp, bar_w, 8.0 * dp);
                    dl.fill_rect(bar_bg, alpha_scale(pal.layer_02, ss_alpha));
                    let fill_w = bar_w * (cb.progress_pct as f32 / 100.0).clamp(0.0, 1.0);
                    dl.fill_rect(
                        Rect::new(bar_bg.x, bar_bg.y, fill_w, bar_bg.h),
                        alpha_scale(accent, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &cb.status_line,
                            FontFace::PlexSansRegular,
                            (10.5 * dp).round(),
                            bar_w,
                        ),
                        pr.x + 14.0 * dp,
                        pr.y + 92.0 * dp,
                        FontFace::PlexSansRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_secondary, ss_alpha),
                    );
                    dl.draw_text(
                        "CLI: aura backup create|resume|verify|list|restore",
                        pr.x + 14.0 * dp,
                        pr.y + 122.0 * dp,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                }
                y += ph + 12.0 * dp;

                let vr = Rect::new(x0, y, cw, (42.0 * dp).round());
                if ss_alpha > 0.01 && is_visible(vr, clip) {
                    draw_carbon_button(
                        dl,
                        app,
                        vr,
                        if de {
                            "MD5 & Manifest verifizieren"
                        } else {
                            "Verify Remote IDs & MD5 Gate"
                        },
                        CarbonIcon::Shield,
                        alpha_scale(pal.support_success, ss_alpha),
                        alpha_scale(pal.interactive_hover, ss_alpha),
                        alpha_scale(pal.text_on_color, ss_alpha),
                        dp,
                        clip,
                        hits,
                        UiAction::VerifyCloudBackup,
                    );
                }
                y += (50.0 * dp).round();
            }
        }
    } else {
        // Restore Wizard
        for (idx, item) in cb.discovered.iter().enumerate() {
            let rr = Rect::new(x0, y, cw, (74.0 * dp).round());
            let selected = idx == cb.selected_restore_idx;
            if ss_alpha > 0.01 && is_visible(rr, clip) {
                dl.fill_rect(rr, alpha_scale(card_bg, ss_alpha));
                dl.stroke_rect(
                    rr,
                    1.0,
                    alpha_scale(
                        if selected {
                            pal.link_primary
                        } else {
                            pal.border_subtle
                        },
                        ss_alpha,
                    ),
                );
                if selected {
                    dl.fill_rect(
                        Rect::new(rr.x, rr.y, (3.0 * dp).round(), rr.h),
                        alpha_scale(pal.link_primary, ss_alpha),
                    );
                }
                dl.draw_text(
                    &item.backup_name,
                    rr.x + 14.0 * dp,
                    rr.y + 12.0 * dp,
                    FontFace::PlexMonoRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                dl.draw_text(
                    &format!(
                        "{} · {} MB · DNA={} · AppData={}",
                        item.device_codename,
                        item.total_mb,
                        if item.has_dna { "YES" } else { "NO" },
                        if item.has_appdata { "YES" } else { "NO" }
                    ),
                    rr.x + 14.0 * dp,
                    rr.y + 38.0 * dp,
                    FontFace::PlexSansRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                let badge = if item.verified_safe_to_unlock {
                    "VERIFIED"
                } else {
                    "UNVERIFIED"
                };
                let (bbg, bfg) = badge_colors(
                    if item.verified_safe_to_unlock {
                        BadgeTone::Success
                    } else {
                        BadgeTone::Warning
                    },
                    pal,
                );
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rr.x + rr.w - 88.0 * dp,
                        rr.y + 12.0 * dp,
                        (76.0 * dp).round(),
                        (20.0 * dp).round(),
                    ),
                    badge,
                    alpha_scale(bbg, ss_alpha),
                    alpha_scale(bfg, ss_alpha),
                    dp,
                );
                hits.push((clip_rect(rr, clip), UiAction::SelectRestoreBackup(idx)));
            }
            y += (82.0 * dp).round();
        }

        let r_toggles = [
            (
                if de {
                    "1-Tap AURA DNA wiederherstellen"
                } else {
                    "1-Tap Restore AURA DNA"
                },
                cb.restore_dna,
                UiAction::ToggleRestoreDna,
            ),
            (
                if de {
                    "App-Daten + SELinux / UID / GID (Root)"
                } else {
                    "Restore AppData + SELinux / UID / GID (Root)"
                },
                cb.restore_appdata,
                UiAction::ToggleRestoreAppData,
            ),
        ];
        for (lbl, on, act) in r_toggles {
            let tr = Rect::new(x0, y, cw, (42.0 * dp).round());
            if ss_alpha > 0.01 && is_visible(tr, clip) {
                dl.fill_rect(tr, alpha_scale(card_bg, ss_alpha));
                dl.stroke_rect(tr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                dl.draw_text(
                    lbl,
                    tr.x + 12.0 * dp,
                    tr.y + 13.0 * dp,
                    FontFace::PlexSansRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let (bbg, bfg) = if on {
                    badge_colors(BadgeTone::Success, pal)
                } else {
                    badge_colors(BadgeTone::Neutral, pal)
                };
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        tr.x + tr.w - 56.0 * dp,
                        tr.y + 10.0 * dp,
                        (44.0 * dp).round(),
                        (22.0 * dp).round(),
                    ),
                    if on { "ON" } else { "OFF" },
                    alpha_scale(bbg, ss_alpha),
                    alpha_scale(bfg, ss_alpha),
                    dp,
                );
                hits.push((clip_rect(tr, clip), act));
            }
            y += (50.0 * dp).round();
        }

        let start_restore = Rect::new(x0, y, cw, (42.0 * dp).round());
        if ss_alpha > 0.01 && is_visible(start_restore, clip) {
            draw_carbon_button(
                dl,
                app,
                start_restore,
                if de {
                    "Streaming-Restore starten (Zip-Slip-Schutz)"
                } else {
                    "Start Streaming Restore (Zip-Slip Guarded)"
                },
                CarbonIcon::Folder,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::StartCloudRestore,
            );
        }
        y += (50.0 * dp).round();
    }

    (y + scroll_y) - vp_y + 24.0 * dp
}

#[allow(clippy::too_many_arguments)]
fn render_linux(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let x0 = vp.x + pad;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::Linux,
        x0,
        y,
        cw,
        "AURA LINUX · ONE ROOTFS, THREE MODES",
        app.strings().nav_linux,
        "Native namespaces (zero PRoot), Seamless Soft-Boot, A/B Cold-Boot & AURA-in-Linux host bridge.",
        pal,
        dp,
        ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);
    y += 8.0 * dp;

    let lui = &app.linux_ui;
    if !lui.status_detail.is_empty() && ss_alpha > 0.01 {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            &lui.status_detail,
            pal.link_primary,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 8.0 * dp;
    }

    // Top Probe button
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, cw.min(220.0 * dp), (36.0 * dp).round()),
            if app.language == Language::De {
                "Kernel prüfen (Probe)"
            } else {
                "Probe Host Kernel"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::LinuxRunProbe,
        );
        y += (44.0 * dp).round();
    }

    // Live capability matrix summary card
    let probe_count = lui.probe_rows.len().max(1);
    let mh = (48.0 * dp + (probe_count as f32) * 19.0 * dp).round();
    let mrect = Rect::new(x0, y, cw, mh);
    if ss_alpha > 0.01 && is_visible(mrect, clip) {
        dl.fill_rect(mrect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(mrect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(mrect.x, mrect.y, (3.0 * dp).round(), mrect.h),
            alpha_scale(
                if lui.probed {
                    pal.support_success
                } else {
                    pal.border_subtle
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            "Pre-Flight Kernel Capability Matrix",
            mrect.x + 14.0 * dp,
            mrect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let mut ly = mrect.y + 38.0 * dp;
        if lui.probe_rows.is_empty() {
            dl.draw_text(
                "Tap Probe Host Kernel to inspect /proc/config.gz & /dev nodes.",
                mrect.x + 14.0 * dp,
                ly,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
        } else {
            for row in &lui.probe_rows {
                let line = format!("{} : {} ({})", row.label, row.status, row.detail);
                dl.draw_text(
                    &truncate_to_width(
                        &line,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    mrect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 19.0 * dp;
            }
        }
    }
    y += mh + 10.0 * dp;

    // Interactive Linux distro profile list
    if !lui.profiles.is_empty() {
        for (idx, prof) in lui.profiles.iter().enumerate() {
            let ph = (52.0 * dp).round();
            let pr = Rect::new(x0, y, cw, ph);
            if ss_alpha > 0.01 && is_visible(pr, clip) {
                let sel = idx == lui.selected_profile_idx;
                dl.fill_rect(
                    pr,
                    alpha_scale(if sel { pal.layer_selected } else { card_bg }, ss_alpha),
                );
                dl.stroke_rect(pr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                dl.fill_rect(
                    Rect::new(pr.x, pr.y, (3.0 * dp).round(), pr.h),
                    alpha_scale(
                        if prof.running {
                            pal.support_success
                        } else if prof.installed {
                            pal.link_primary
                        } else {
                            pal.border_subtle
                        },
                        ss_alpha,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &prof.name,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        cw - 110.0 * dp,
                    ),
                    pr.x + 12.0 * dp,
                    pr.y + 9.0 * dp,
                    FontFace::PlexSansMedium,
                    (12.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                dl.draw_text(
                    &format!(
                        "{} · {} · {} MB min",
                        prof.arch, prof.init_system, prof.min_storage_mb
                    ),
                    pr.x + 12.0 * dp,
                    pr.y + 30.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                let tag = if prof.running {
                    "RUNNING"
                } else if prof.installed {
                    "INSTALLED"
                } else {
                    "REMOTE"
                };
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        pr.x + pr.w - 86.0 * dp,
                        pr.y + 15.0 * dp,
                        74.0 * dp,
                        20.0 * dp,
                    ),
                    tag,
                    alpha_scale(
                        if prof.running {
                            pal.support_success
                        } else {
                            pal.layer_02
                        },
                        ss_alpha,
                    ),
                    alpha_scale(
                        if prof.running {
                            pal.text_on_color
                        } else {
                            pal.text_secondary
                        },
                        ss_alpha,
                    ),
                    dp,
                );
                hits.push((clip_rect(pr, clip), UiAction::LinuxSelectProfile(idx)));
            }
            y += ph + 4.0 * dp;
        }
        if let Some(sel_prof) = lui.selected_profile()
            && ss_alpha > 0.01
        {
            y += 6.0 * dp;
            let bgap = (6.0 * dp).round();
            let bw = ((cw - bgap * 2.0) / 3.0).floor();
            let bh = (36.0 * dp).round();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, bw, bh),
                if sel_prof.installed {
                    "Re-Install"
                } else {
                    "Install"
                },
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::LinuxInstallProfile(sel_prof.id.clone()),
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + bw + bgap, y, bw, bh),
                if sel_prof.running { "Stop" } else { "Start" },
                CarbonIcon::Power,
                alpha_scale(
                    if sel_prof.running {
                        pal.button_danger
                    } else {
                        pal.support_success
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                if sel_prof.running {
                    UiAction::LinuxStopProfile(sel_prof.id.clone())
                } else {
                    UiAction::LinuxStartProfile(sel_prof.id.clone())
                },
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + (bw + bgap) * 2.0, y, bw, bh),
                "Terminal",
                CarbonIcon::Terminal,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::LinuxOpenInTerminal(sel_prof.id.clone()),
            );
            y += bh + 10.0 * dp;
        }
    }

    // 3 Native Execution Stages (Stage 1 always active; Stage 2 TEMP ROOT; Stage 3 LOCKED BL)
    let stages: [(CapabilityId, &str, &str); 3] = [
        (
            CapabilityId::LinuxStage1Namespaces,
            if app.language == Language::De {
                "Stufe 1 · Side-by-Side (Namespaces)"
            } else {
                "Stage 1 · Side-by-Side (Namespaces)"
            },
            "Loop images + unshare PID/MNT/UTS/IPC alongside Android",
        ),
        (
            CapabilityId::LinuxStage2SoftBoot,
            if app.language == Language::De {
                "Stufe 2 · Fullscreen Soft-Boot (Pfad B)"
            } else {
                "Stage 2 · Fullscreen Soft-Boot (Path B)"
            },
            "RAM userspace handover into full Wayland/DRM desktop",
        ),
        (
            CapabilityId::LinuxStage3ColdBoot,
            if app.language == Language::De {
                "Stufe 3 · Cold-Boot Linux-Slot"
            } else {
                "Stage 3 · Cold-Boot Linux Slot"
            },
            "Dedicated A/B Linux boot partition cold-boot",
        ),
    ];
    for (cap_id, title, desc) in stages {
        let av = app.capability_availability(cap_id);
        let badge = av.badge();
        let is_disabled = badge.is_some();
        let sh = if is_disabled {
            (92.0 * dp).round()
        } else {
            (70.0 * dp).round()
        };
        let srect = Rect::new(x0, y, cw, sh);
        if ss_alpha > 0.01 && is_visible(srect, clip) {
            dl.fill_rect(
                srect,
                alpha_scale(
                    if is_disabled {
                        pal.surface_disabled
                    } else {
                        card_bg
                    },
                    ss_alpha,
                ),
            );
            dl.stroke_rect(
                srect,
                1.0,
                alpha_scale(
                    if is_disabled {
                        pal.border_disabled
                    } else {
                        pal.border_subtle
                    },
                    ss_alpha,
                ),
            );
            dl.fill_rect(
                Rect::new(srect.x, srect.y, (3.0 * dp).round(), srect.h),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.support_success
                    },
                    ss_alpha,
                ),
            );
            dl.draw_text(
                &truncate_to_width(
                    title,
                    FontFace::PlexSansMedium,
                    (13.0 * dp).round(),
                    (cw - 120.0 * dp).max(80.0),
                ),
                srect.x + 14.0 * dp,
                srect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (13.0 * dp).round(),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            dl.draw_text(
                &truncate_to_width(
                    desc,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                srect.x + 14.0 * dp,
                srect.y + 36.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(
                    if is_disabled {
                        pal.text_disabled
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
            );
            if let Some(b) = badge {
                draw_disabled_carbon_button(
                    dl,
                    Rect::new(
                        srect.x + 14.0 * dp,
                        srect.y + 56.0 * dp,
                        (cw - 28.0 * dp).min(260.0 * dp),
                        (26.0 * dp).round(),
                    ),
                    title,
                    b,
                    cap_id,
                    pal,
                    dp,
                    ss_alpha,
                    clip,
                    hits,
                );
            } else {
                let (tbg, tfg) = badge_colors(BadgeTone::Success, pal);
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        srect.x + srect.w - 92.0 * dp,
                        srect.y + 10.0 * dp,
                        78.0 * dp,
                        (20.0 * dp).round(),
                    ),
                    "AVAILABLE",
                    alpha_scale(tbg, ss_alpha),
                    alpha_scale(tfg, ss_alpha),
                    dp,
                );
            }
        }
        y += sh + 8.0 * dp;
    }
    y += 16.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_terminal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let x0 = vp.x + pad;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);
    let tui = &app.terminal_ui;

    y = draw_page_header(
        dl,
        x0,
        y,
        cw,
        "AURA TERMINAL · NATIVE PTY",
        app.strings().nav_terminal,
        "VT100/TrueColor grid, dirty-row DisplayList opcode (0x0C), Zero-Trust profiles & Carbon OSK.",
        pal,
        dp,
        ss_alpha,
    );
    y += 8.0 * dp;

    // Privilege profile & session status banner
    let bar_h = (34.0 * dp).round();
    let bar = Rect::new(x0, y, cw, bar_h);
    if ss_alpha > 0.01 && is_visible(bar, clip) {
        let is_rec = app.root_schema.context == ExecutionContext::CustomRecovery;
        let accent = if !tui.active || is_rec {
            pal.support_warning
        } else {
            pal.support_success
        };
        dl.fill_rect(bar, alpha_scale(pal.layer_02, ss_alpha));
        dl.fill_rect(
            Rect::new(bar.x, bar.y, (3.0 * dp).round(), bar.h),
            alpha_scale(accent, ss_alpha),
        );
        let status_txt = if tui.alive {
            format!("{} · {} · LIVE PTY", tui.session_id, tui.profile_label)
        } else if let Some(err) = &tui.last_error {
            format!("OFFLINE · {err}")
        } else {
            "NO ACTIVE PTY · TAP START PTY".into()
        };
        dl.draw_text(
            &truncate_to_width(
                &status_txt,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                cw - 24.0 * dp,
            ),
            bar.x + 12.0 * dp,
            bar.y + 10.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(accent, ss_alpha),
        );
    }
    y += bar_h + 6.0 * dp;

    // Terminal viewport rendered via OP_DRAW_TERMINAL_GRID (0x0C)
    let term_h = (252.0 * dp).round();
    let term_rect = Rect::new(x0, y, cw, term_h);
    if ss_alpha > 0.01 && is_visible(term_rect, clip) {
        hits.push((clip_rect(term_rect, clip), UiAction::TermToggleIme));
        dl.fill_rect(term_rect, alpha_scale(ibm::GRAY_100, ss_alpha));
        dl.stroke_rect(term_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        if tui.grid_rows.is_empty() {
            let empty_msg = if tui.alive {
                "PTY connected — waiting for shell output (tap `id` or `ls` below)."
            } else {
                "No live /dev/ptmx session — tap Start PTY below."
            };
            dl.draw_text(
                &truncate_to_width(
                    empty_msg,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    cw - 24.0 * dp,
                ),
                term_rect.x + 12.0 * dp,
                term_rect.y + 16.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(ibm::GRAY_30, ss_alpha),
            );
        } else {
            let rows_encoded: Vec<(u16, Vec<crate::display_list::TerminalGridSpan<'_>>)> = tui
                .grid_rows
                .iter()
                .map(|r| {
                    let spans = r
                        .spans
                        .iter()
                        .map(|sp| crate::display_list::TerminalGridSpan {
                            col_start: sp.col_start,
                            fg: Rgba::rgb(sp.fg_rgb[0], sp.fg_rgb[1], sp.fg_rgb[2]),
                            bg: Rgba::rgb(sp.bg_rgb[0], sp.bg_rgb[1], sp.bg_rgb[2]),
                            flags: u8::from(sp.bold) | (u8::from(sp.underline) << 1),
                            text: &sp.text,
                        })
                        .collect();
                    (r.row, spans)
                })
                .collect();
            let payload = crate::display_list::encode_terminal_grid_rows(&rows_encoded);
            let cell_w = ((cw - 16.0 * dp) / tui.cols.max(20) as f32).max(5.0 * dp);
            let cell_h = ((term_h - 16.0 * dp) / tui.rows.max(8) as f32).max(11.0 * dp);
            dl.draw_terminal_grid(
                term_rect.x + 8.0 * dp,
                term_rect.y + 8.0 * dp,
                cell_w,
                cell_h,
                &payload,
            );
        }
    }
    y += term_h + 6.0 * dp;

    // Clickable Extra-keys bar
    let keys = [
        "ESC", "TAB", "CTRL", "ALT", "←", "↓", "↑", "→", "|", "/", "↵",
    ];
    let kw = (cw / keys.len() as f32).floor();
    let kh = (34.0 * dp).round();
    for (idx, k) in keys.iter().enumerate() {
        let kr = Rect::new(x0 + idx as f32 * kw, y, kw - 2.0 * dp, kh);
        if ss_alpha > 0.01 && is_visible(kr, clip) {
            let latched = (*k == "CTRL" && tui.ctrl_latched) || (*k == "ALT" && tui.alt_latched);
            dl.fill_rect(
                kr,
                alpha_scale(if latched { pal.interactive } else { card_bg }, ss_alpha),
            );
            dl.stroke_rect(kr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.draw_text(
                k,
                kr.x + 4.0 * dp,
                kr.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if latched {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            let act = match *k {
                "CTRL" => UiAction::TermToggleCtrl,
                "ALT" => UiAction::TermToggleAlt,
                other => UiAction::TermExtraKey(other.into()),
            };
            hits.push((clip_rect(kr, clip), act));
        }
    }
    y += kh + 8.0 * dp;

    // Quick-command & session control bar
    if ss_alpha > 0.01 {
        let bgap = (6.0 * dp).round();
        let bw = ((cw - bgap * 3.0) / 4.0).floor();
        let bh = (34.0 * dp).round();
        let btns = [
            (
                if tui.alive { "id" } else { "Start PTY" },
                if tui.alive {
                    UiAction::TermQuickCmd("id".into())
                } else {
                    UiAction::TermSpawnOrAttach
                },
            ),
            ("ls -la", UiAction::TermQuickCmd("ls -la".into())),
            ("clear", UiAction::TermQuickCmd("clear".into())),
            (
                if tui.ime_open { "IME: ON" } else { "Keyboard" },
                UiAction::TermToggleIme,
            ),
        ];
        for (i, (lbl, act)) in btns.into_iter().enumerate() {
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + i as f32 * (bw + bgap), y, bw, bh),
                lbl,
                CarbonIcon::Terminal,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                act,
            );
        }
        y += bh + 6.0 * dp;
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, cw.min(180.0 * dp), (32.0 * dp).round()),
            "Restart PTY",
            CarbonIcon::Rotate,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TermSpawnOrAttach,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(
                x0 + cw.min(180.0 * dp) + bgap,
                y,
                cw.min(130.0 * dp),
                (32.0 * dp).round(),
            ),
            "Kill PTY",
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TermKill,
        );
        y += (42.0 * dp).round();
    }

    // Rich-Blocks & CLI summary card
    let ch = (96.0 * dp).round();
    let crect = Rect::new(x0, y, cw, ch);
    if ss_alpha > 0.01 && is_visible(crect, clip) {
        dl.fill_rect(crect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(crect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(crect.x, crect.y, (3.0 * dp).round(), crect.h),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        dl.draw_text(
            "Persistent PTY Multiplexer & Carbon OSK",
            crect.x + 14.0 * dp,
            crect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        dl.draw_text(
            "Opcode: OP_DRAW_TERMINAL_GRID (0x0C) · RLE dirty rows",
            crect.x + 14.0 * dp,
            crect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        dl.draw_text(
            "CLI: aura term new|list|attach|kill|exec",
            crect.x + 14.0 * dp,
            crect.y + 58.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += ch + 24.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_slots_and_storage(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let x0 = vp.x + pad;
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);

    // Header
    y = draw_page_header_limited(
        dl,
        app,
        NavTab::SlotsAndStorage,
        x0,
        y,
        cw,
        "A/B SLOTS, DNA & SUPER STORAGE",
        if app.language == Language::De {
            "A/B-Slots, DNA & Speicher"
        } else {
            "A/B Slots, DNA & Storage"
        },
        "Try-Once BCB switching, Shared-Root, AURA DNA Time Machine, and RO2RW / DFE storage tools.",
        pal,
        dp,
        ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);
    y += 8.0 * dp;

    // Interactive Carbon Sub-Tab bar
    let tabs = ["A/B Slots", "DNA & Time Machine", "Super / RO2RW & DFE"];
    let tab_w = (cw / 3.0).floor();
    let tab_h = 34.0 * dp;
    for (idx, label) in tabs.iter().enumerate() {
        let tr = Rect::new(x0 + idx as f32 * tab_w, y, tab_w - 2.0 * dp, tab_h);
        if ss_alpha > 0.01 && is_visible(tr, clip) {
            let active = idx == app.slots_subtab;
            dl.fill_rect(
                tr,
                alpha_scale(if active { pal.layer_02 } else { pal.layer_01 }, ss_alpha),
            );
            if active {
                dl.fill_rect(
                    Rect::new(tr.x, tr.y + tr.h - 2.0 * dp, tr.w, 2.0 * dp),
                    alpha_scale(pal.link_primary, ss_alpha),
                );
            }
            dl.draw_text(
                &truncate_to_width(
                    label,
                    FontFace::PlexSansMedium,
                    (11.0 * dp).round(),
                    tr.w - 10.0 * dp,
                ),
                tr.x + 8.0 * dp,
                tr.y + 10.0 * dp,
                FontFace::PlexSansMedium,
                (11.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_primary
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
            );
            hits.push((tr, UiAction::SetSlotsSubtab(idx)));
        }
    }
    y += tab_h + 14.0 * dp;

    // DNA & Time Machine card (highlighted when subtab == 1)
    if app.slots_subtab == 1 {
        let sui = &app.slots_ui;
        let dna_h = (196.0 * dp).round();
        let dna_rect = Rect::new(x0, y, cw, dna_h);
        if ss_alpha > 0.01 && is_visible(dna_rect, clip) {
            dl.fill_rect(dna_rect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(dna_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.fill_rect(
                Rect::new(dna_rect.x, dna_rect.y, (3.0 * dp).round(), dna_rect.h),
                alpha_scale(pal.support_info, ss_alpha),
            );
            dl.draw_text(
                "AURA DNA & Time Machine (Reproducible Android)",
                dna_rect.x + 14.0 * dp,
                dna_rect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let lines = [
                sui.dna_last_export_summary.clone().unwrap_or_else(|| {
                    "Lockfile  : aura-state.lock.toml (secrets excluded)".into()
                }),
                sui.dna_last_qr
                    .as_deref()
                    .map(|q| format!("QR        : {}", q.chars().take(48).collect::<String>()))
                    .unwrap_or_else(|| "Migration : Tap Export DNA & QR below".into()),
                "Privacy   : vault-keys.enc & attest/ hard-excluded".into(),
                "CLI       : aura dna export | aura dna qr | aura dna import".into(),
            ];
            let mut ly = dna_rect.y + 38.0 * dp;
            for line in lines {
                dl.draw_text(
                    &truncate_to_width(
                        &line,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    dna_rect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 19.0 * dp;
            }
            draw_carbon_button(
                dl,
                app,
                Rect::new(
                    dna_rect.x + 14.0 * dp,
                    dna_rect.y + 136.0 * dp,
                    (cw - 28.0 * dp).min(240.0 * dp),
                    (38.0 * dp).round(),
                ),
                if app.language == Language::De {
                    "DNA & QR exportieren"
                } else {
                    "Export DNA & QR"
                },
                CarbonIcon::Shield,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DnaRunExport,
            );
        }
        y += dna_h + 24.0 * dp;
        return (y + scroll_y) - vp.y;
    }

    if app.slots_subtab == 2 {
        let super_flash_av = app.capability_availability(CapabilityId::SuperRo2RwDirectFlash);
        let sui = &app.slots_ui;
        let sup_h = (196.0 * dp).round();
        let sup_rect = Rect::new(x0, y, cw, sup_h);
        if ss_alpha > 0.01 && is_visible(sup_rect, clip) {
            dl.fill_rect(sup_rect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(sup_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.fill_rect(
                Rect::new(sup_rect.x, sup_rect.y, (3.0 * dp).round(), sup_rect.h),
                alpha_scale(pal.support_warning, ss_alpha),
            );
            dl.draw_text(
                "Super Dynamic Partitions · RO2RW & DFE",
                sup_rect.x + 14.0 * dp,
                sup_rect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let lines = [
                sui.super_summary.clone().unwrap_or_else(|| {
                    "Parser    : Tap Inspect Super to read liblp metadata".into()
                }),
                "Default   : Build-Only verifiable image output".into(),
                "Guards    : Backup SHA-256 + Unmount + Physical Gate".into(),
                "CLI       : aura super inspect|ro2rw|dfe|backup|restore".into(),
            ];
            let mut ly = sup_rect.y + 38.0 * dp;
            for line in lines {
                dl.draw_text(
                    &truncate_to_width(
                        &line,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    sup_rect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 19.0 * dp;
            }
            if let CapabilityAvailability::Unavailable { badge, .. } = super_flash_av {
                draw_disabled_carbon_button(
                    dl,
                    Rect::new(
                        sup_rect.x + 14.0 * dp,
                        sup_rect.y + 138.0 * dp,
                        (cw - 28.0 * dp).min(340.0 * dp),
                        (34.0 * dp).round(),
                    ),
                    "RO2RW DirectFlash / DFE / vbmeta",
                    badge,
                    CapabilityId::SuperRo2RwDirectFlash,
                    pal,
                    dp,
                    ss_alpha,
                    clip,
                    hits,
                );
            } else {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(
                        sup_rect.x + 14.0 * dp,
                        sup_rect.y + 136.0 * dp,
                        (cw - 28.0 * dp).min(240.0 * dp),
                        (38.0 * dp).round(),
                    ),
                    if app.language == Language::De {
                        "Super prüfen"
                    } else {
                        "Inspect Super"
                    },
                    CarbonIcon::Storage,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::SuperRunInspect,
                );
            }
        }
        y += sup_h + 24.0 * dp;
        return (y + scroll_y) - vp.y;
    }

    // Slot cards (_a / _b)
    let active_sfx = if app.slots_ui.live_probed {
        app.slots_ui.active_slot_label.as_str()
    } else if app.telemetry.active_slot.contains('b') {
        "_b"
    } else {
        "_a"
    };
    let cards = [
        (
            "SLOT _a · PRIMARY",
            active_sfx == "_a",
            pal.support_success,
            [
                "BCB Flags       : priority=15 · retry=7 · successful=true",
                "Root Scope      : Shared + Slot A (profile_a.toml)",
                "Try-Once Ready  : Yes (VAB Merge Guard checked)",
            ],
        ),
        (
            "SLOT _b · SECONDARY",
            active_sfx == "_b",
            pal.support_info,
            [
                "BCB Flags       : priority=14 · retry=7 · successful=true",
                "Root Scope      : Shared + Slot B (profile_b.toml)",
                "Cross-Slot Sync : 1-Tap Boot Patch & Known-Good Clone",
            ],
        ),
    ];
    for (title, is_active, accent, lines) in cards {
        let ch = (112.0 * dp).round();
        let rect = Rect::new(x0, y, cw, ch);
        if ss_alpha > 0.01 && is_visible(rect, clip) {
            dl.fill_rect(rect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            dl.fill_rect(
                Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                alpha_scale(accent, ss_alpha),
            );
            dl.draw_text(
                title,
                rect.x + 14.0 * dp,
                rect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let badge = if is_active { "ACTIVE" } else { "INACTIVE" };
            let skey = if title.contains("_a") {
                "slot_a"
            } else {
                "slot_b"
            };
            let sexp = app.tiles.is_expanded(skey);
            dl.draw_text(
                &format!("{badge} {}", if sexp { "▴" } else { "▾" }),
                rect.x + rect.w - 94.0 * dp,
                rect.y + 14.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(accent, ss_alpha),
            );
            hits.push((
                clip_rect(rect, clip),
                UiAction::ToggleTileExpand(skey.into()),
            ));
            let mut ly = rect.y + 40.0 * dp;
            for line in lines {
                dl.draw_text(
                    &truncate_to_width(
                        line,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    ly,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                ly += 19.0 * dp;
            }
        }
        y += ch + 10.0 * dp;
    }

    // Shared AURA Dual-Boot & Bootloop-Guard card
    let slot_switch_av = app.capability_availability(CapabilityId::SlotSwitchAndCloning);
    let dh = if slot_switch_av.is_available() {
        (128.0 * dp).round()
    } else {
        (178.0 * dp).round()
    };
    let drect = Rect::new(x0, y, cw, dh);
    if ss_alpha > 0.01 && is_visible(drect, clip) {
        dl.fill_rect(drect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(drect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(drect.x, drect.y, (3.0 * dp).round(), drect.h),
            alpha_scale(pal.support_warning, ss_alpha),
        );
        dl.draw_text(
            "Shared AURA Backing Store & VAB Guard",
            drect.x + 14.0 * dp,
            drect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let dlines = [
            "Backing Store   : /metadata/aura/aura_shared.img",
            "Module Routing  : Shared | Slot A | Slot B (ro.boot.slot_suffix)",
            "Bootloop Guard  : 3-Fail cross-slot rescue + pstore excerpt",
            "CLI             : aura slot status|switch [--try-once]|profile",
        ];
        let mut ly = drect.y + 38.0 * dp;
        for line in dlines {
            dl.draw_text(
                &truncate_to_width(
                    line,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    cw - 28.0 * dp,
                ),
                drect.x + 14.0 * dp,
                ly,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            ly += 19.0 * dp;
        }
        if let CapabilityAvailability::Unavailable { badge, .. } = slot_switch_av {
            draw_disabled_carbon_button(
                dl,
                Rect::new(
                    drect.x + 14.0 * dp,
                    drect.y + 128.0 * dp,
                    (cw - 28.0 * dp).min(340.0 * dp),
                    (34.0 * dp).round(),
                ),
                if app.language == Language::De {
                    "Slot-Switch (BCB) & Dual-Boot-Cloning"
                } else {
                    "Slot Switch (BCB) & Dual-Boot Cloning"
                },
                badge,
                CapabilityId::SlotSwitchAndCloning,
                pal,
                dp,
                ss_alpha,
                clip,
                hits,
            );
        }
    }
    y += dh + 12.0 * dp;
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, cw.min(220.0 * dp), (36.0 * dp).round()),
            if app.language == Language::De {
                "Slots aktualisieren"
            } else {
                "Refresh Slots"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::SlotsRefresh,
        );
        y += (44.0 * dp).round();
    }
    (y + scroll_y) - vp.y
}

fn render_overview(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let t = &app.telemetry;
    let card_bg = card_surface(pal, app);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);

    let hx = x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp);
    y = draw_page_header(
        dl,
        hx,
        y + (1.0 - hdr_k) * (10.0 * dp) - ss * (110.0 * dp),
        cw,
        s.overview_eyebrow,
        s.overview_title,
        s.overview_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    y = render_zygote_sync_banner(dl, app, pal, x0, y, cw, card_bg, dp, clip, ss_alpha, hits);

    // 1-Tap OTA Update notification card (only visible when a newer release was detected).
    if let Some(upd) = &app.available_update {
        let uh = (108.0 * dp).round();
        let urect = Rect::new(x0, y, cw, uh);
        if ss_alpha > 0.01 && is_visible(urect, clip) {
            dl.fill_rect(urect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(urect, 1.0, alpha_scale(pal.support_success, ss_alpha));
            dl.fill_rect(
                Rect::new(urect.x, urect.y, (3.0 * dp).round(), urect.h),
                alpha_scale(pal.support_success, ss_alpha),
            );
            let title = format!(
                "AURA Update: {} -> {}",
                upd.current_version, upd.latest_version
            );
            dl.draw_text(
                &title,
                urect.x + 14.0 * dp,
                urect.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (12.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    &format!("{} · {}", upd.asset_name, upd.notes_preview),
                    FontFace::PlexSansRegular,
                    (10.5 * dp).round(),
                    (cw - 28.0 * dp).max(120.0),
                ),
                urect.x + 14.0 * dp,
                urect.y + 32.0 * dp,
                FontFace::PlexSansRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            let install_btn = Rect::new(
                urect.x + 14.0 * dp,
                urect.y + 56.0 * dp,
                (cw - 28.0 * dp).max(140.0),
                (38.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                install_btn,
                s.self_update_install_btn,
                CarbonIcon::Shield,
                alpha_scale(pal.support_success, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::ApplySelfUpdate,
            );
        }
        y += uh + 12.0 * dp;
    }

    // Pre-Unlock Cloud Backup quick-tile (ONLY when LockedBootloaderGuard is active and Files route is enabled).
    if app.runtime_state.write_guard_active && NavTab::Files.is_enabled_in_ui() {
        let th = (94.0 * dp).round();
        let trect = Rect::new(x0, y, cw, th);
        if ss_alpha > 0.01 && is_visible(trect, clip) {
            dl.fill_rect(trect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(trect, 1.0, alpha_scale(pal.link_primary, ss_alpha));
            dl.fill_rect(
                Rect::new(trect.x, trect.y, (3.0 * dp).round(), trect.h),
                alpha_scale(pal.link_primary, ss_alpha),
            );
            dl.draw_text(
                s.backup_pre_unlock_title,
                trect.x + 14.0 * dp,
                trect.y + 12.0 * dp,
                FontFace::PlexSansMedium,
                (13.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            draw_text_wrapped_dl(
                dl,
                s.backup_pre_unlock_body,
                trect.x + 14.0 * dp,
                trect.y + 34.0 * dp,
                (cw - 170.0 * dp).max(120.0),
                FontFace::PlexSansRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
                Some(2),
            );
            let btn_w = (142.0 * dp).min((cw * 0.42).max(110.0));
            let btn_r = Rect::new(
                trect.x + trect.w - btn_w - 12.0 * dp,
                trect.y + (th - 36.0 * dp) * 0.5,
                btn_w,
                (36.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                btn_r,
                s.backup_pre_unlock_cta,
                CarbonIcon::Folder,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::OpenCloudBackup,
            );
        }
        y += th + 12.0 * dp;
    }

    if let Some(msg) = &app.status_banner {
        let (bs, ba) = part_curve(ss, 0);
        if ba > 0.01 {
            y = draw_inline_notice(
                dl,
                x0 - bs * (vp.w * 0.65),
                y,
                cw,
                msg,
                alpha_scale(pal.support_info, ba),
                pal,
                alpha_scale(card_bg, ba),
                dp,
                clip,
            );
            y += 12.0 * dp;
        }
    }

    let metrics_data: [(&str, String, String, CarbonIcon, Rgba); 8] = [
        (
            "DEVICE",
            t.model.clone(),
            format!("{} · {}", t.codename, t.abi),
            CarbonIcon::Chip,
            pal.link_primary,
        ),
        (
            "ANDROID RUNTIME",
            format!("Android {}", t.android_version),
            format!("API {} · {}", t.api_level, t.runtime_env),
            CarbonIcon::Dashboard,
            pal.link_primary,
        ),
        (
            "ROOT & SLOT",
            t.root_provider.clone(),
            format!("Active slot {}", t.active_slot),
            CarbonIcon::Shield,
            pal.support_success,
        ),
        (
            "DISPLAY",
            format!("{}×{}", m.width, m.height),
            format!(
                "{} Hz · {}° · {:?}",
                t.refresh_hz,
                app.rotation.degrees(),
                m.viewport
            ),
            CarbonIcon::Rotate,
            pal.link_primary,
        ),
        (
            "BATTERY",
            t.battery_pct.map_or("N/A".into(), |b| format!("{b}%")),
            "PowerManager WakeLock active".into(),
            CarbonIcon::Power,
            pal.support_success,
        ),
        (
            "MODULES",
            format!("{} installed", t.modules.len()),
            format!("{} active", t.modules.iter().filter(|x| x.enabled).count()),
            CarbonIcon::Modules,
            pal.link_primary,
        ),
        (
            "STORAGE",
            format!("{} / {} GB", t.storage_used_gb, t.storage_total_gb),
            "Internal /data partition".into(),
            CarbonIcon::Storage,
            pal.link_primary,
        ),
        (
            "KERNEL",
            truncate_to_width(
                &t.kernel_release,
                FontFace::PlexMonoRegular,
                (13.0 * dp).round(),
                cw / m.grid_cols as f32 - 32.0 * dp,
            ),
            "Pure-Rust musl · GPU DisplayList".into(),
            CarbonIcon::Settings,
            pal.text_secondary,
        ),
    ];

    let cols = m.grid_cols;
    let gap = (2.0 * dp).max(1.0);
    let tile_w = (cw - gap * (cols as f32 - 1.0)) / cols as f32;
    let tile_h = (104.0 * dp).round();

    for (idx, (eyebrow, big_val, sub, icon, accent)) in metrics_data.iter().enumerate() {
        let tk_in = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        let col = idx % cols;
        let row = idx / cols;
        let (part_slide, part_fade) = part_curve(ss, row);
        let tk = tk_in * part_fade;
        if tk <= 0.01 {
            continue;
        }
        let side = if col * 2 < cols { -1.0 } else { 1.0 };
        let part_dx = side * part_slide * (vp.w * 0.78 + 48.0 * dp);
        let rx = x0
            + col as f32 * (tile_w + gap)
            + (1.0 - tk_in) * app.tab_direction * (10.0 * dp)
            + part_dx;
        let ry = y + row as f32 * (tile_h + gap) + (1.0 - tk_in) * (16.0 * dp);
        let rect = Rect::new(rx, ry, tile_w, tile_h);
        if is_visible(rect, clip) {
            dl.fill_rect(rect, alpha_scale(card_bg, tk));
            if app.kinetic.enabled {
                dl.stroke_rect(
                    rect,
                    (1.0 * dp).max(1.0),
                    alpha_scale(pal.border_subtle, tk * 0.65),
                );
            }
            if idx < 2 {
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, rect.w * tk, (2.0 * dp).max(1.0)),
                    alpha_scale(*accent, tk),
                );
            }
            let ip = 14.0 * dp;
            dl.draw_text(
                eyebrow,
                rect.x + ip,
                rect.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, tk),
            );
            let isz = (16.0 * dp).round();
            draw_icon(
                dl,
                *icon,
                rect.x + rect.w - ip - isz,
                rect.y + 12.0 * dp,
                isz,
                alpha_scale(*accent, tk),
            );

            let val_sz = (18.5 * dp).round();
            let val_fit =
                truncate_to_width(big_val, FontFace::PlexSansLight, val_sz, rect.w - ip * 2.0);
            dl.draw_text(
                &val_fit,
                rect.x + ip,
                rect.y + 34.0 * dp,
                FontFace::PlexSansLight,
                val_sz,
                alpha_scale(pal.text_primary, tk),
            );
            let sub_sz = (11.5 * dp).round();
            let sub_fit =
                truncate_to_width(sub, FontFace::PlexSansRegular, sub_sz, rect.w - ip * 2.0);
            dl.draw_text(
                &sub_fit,
                rect.x + ip,
                rect.y + 68.0 * dp,
                FontFace::PlexSansRegular,
                sub_sz,
                alpha_scale(pal.text_secondary, tk),
            );
            // Interactive IBM Carbon affordance: Drill-Down (→) or Expandable (▾/▴)
            let tile_action = match idx {
                2 => Some((
                    "→",
                    UiAction::DrillDown {
                        tab: NavTab::Root,
                        root_subtab: Some(RootSubtab::Controls),
                        slots_subtab: None,
                        files_subtab: None,
                    },
                )),
                4 => Some((
                    "→",
                    UiAction::DrillDown {
                        tab: NavTab::DeskInstrument,
                        root_subtab: None,
                        slots_subtab: None,
                        files_subtab: None,
                    },
                )),
                5 => Some((
                    "→",
                    UiAction::DrillDown {
                        tab: NavTab::Modules,
                        root_subtab: None,
                        slots_subtab: None,
                        files_subtab: None,
                    },
                )),
                6 => Some((
                    "→",
                    UiAction::DrillDown {
                        tab: NavTab::Files,
                        root_subtab: None,
                        slots_subtab: None,
                        files_subtab: Some(FilesSubtab::StorageWorlds),
                    },
                )),
                _ => {
                    let key = format!("ov_tile_{idx}");
                    let exp = app.tiles.is_expanded(&key);
                    Some((if exp { "▴" } else { "▾" }, UiAction::ToggleTileExpand(key)))
                }
            };
            if let Some((glyph, act)) = tile_action {
                dl.draw_text(
                    glyph,
                    rect.x + rect.w - ip - (12.0 * dp),
                    rect.y + rect.h - (22.0 * dp),
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.link_primary, tk),
                );
                hits.push((clip_rect(rect, clip), act));
            }
        }
    }

    let rows = metrics_data.len().div_ceil(cols);
    y += rows as f32 * (tile_h + gap) + 8.0 * dp;

    // Inline expanded detail drawer for any expanded Overview telemetry tile
    let expanded_ov = [0usize, 1, 3, 7]
        .into_iter()
        .find(|i| app.tiles.is_expanded(&format!("ov_tile_{i}")));
    if let Some(ei) = expanded_ov {
        let key = format!("ov_tile_{ei}");
        let p = app.tiles.progress(&key);
        let eh = ((52.0 * dp) * p).round().max(1.0);
        let er = Rect::new(x0, y, cw, eh);
        if ss_alpha > 0.01 && p > 0.1 && is_visible(er, clip) {
            dl.fill_rect(er, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(er, 1.0, alpha_scale(pal.link_primary, ss_alpha));
            dl.fill_rect(
                Rect::new(er.x, er.y, (3.0 * dp).round(), er.h),
                alpha_scale(pal.link_primary, ss_alpha),
            );
            let detail = match ei {
                0 => format!("ABI {} · {} · Codename {}", t.abi, t.model, t.codename),
                1 => format!(
                    "Android {} · API {} · {}",
                    t.android_version, t.api_level, t.runtime_env
                ),
                3 => format!(
                    "{}×{} @ {} Hz · {}° · Scale {:.0}%",
                    m.width,
                    m.height,
                    t.refresh_hz,
                    app.rotation.degrees(),
                    app.ui_scale * 100.0
                ),
                _ => format!(
                    "Kernel {} · AURA {}",
                    t.kernel_release,
                    crate::aura_build_version()
                ),
            };
            dl.draw_text(
                &truncate_to_width(
                    &detail,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                er.x + 12.0 * dp,
                er.y + (eh * 0.5 - 6.0 * dp).max(4.0),
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
        }
        y += eh + 8.0 * dp;
    }

    // Compact 1-row quick-launch drill-down strip
    if ss_alpha > 0.01 {
        let qitems = [
            ("Grants", NavTab::Root, Some(RootSubtab::Grants)),
            ("Tune", NavTab::Root, Some(RootSubtab::Tune)),
            ("Term", NavTab::Terminal, None),
            ("Linux", NavTab::Linux, None),
            ("Files", NavTab::Files, None),
            ("Vault", NavTab::Root, Some(RootSubtab::Vault)),
            ("Desk", NavTab::DeskInstrument, None),
        ];
        let qgap = (3.0 * dp).round();
        let qw = ((cw - qgap * (qitems.len() as f32 - 1.0)) / qitems.len() as f32).floor();
        let qh = (30.0 * dp).round();
        for (qi, (lbl, tab, rs)) in qitems.into_iter().enumerate() {
            let qr = Rect::new(x0 + qi as f32 * (qw + qgap), y, qw, qh);
            if is_visible(qr, clip) {
                dl.fill_rect(qr, alpha_scale(card_bg, ss_alpha));
                dl.stroke_rect(qr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                let lw = measure_text(lbl, FontFace::PlexMonoRegular, (9.0 * dp).round());
                dl.draw_text(
                    lbl,
                    qr.x + ((qr.w - lw) * 0.5).max(2.0),
                    qr.y + 9.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.0 * dp).round(),
                    alpha_scale(pal.link_primary, ss_alpha),
                );
                hits.push((
                    clip_rect(qr, clip),
                    UiAction::DrillDown {
                        tab,
                        root_subtab: rs,
                        slots_subtab: None,
                        files_subtab: None,
                    },
                ));
            }
        }
        y += qh + 10.0 * dp;
    }

    // Animated Data Partition Utilization Bar (glides smoothly downward & fades out)
    let (bar_slide, bar_fade) = part_curve(ss, 4);
    let bar_k = stagger_progress(vt, 8, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * bar_fade;
    let bar_tile = Rect::new(
        x0,
        y + (1.0 - stagger_progress(vt, 8, 0.04, 0.50, IbmCurve::ExpressiveEntrance)) * (12.0 * dp)
            + bar_slide * (180.0 * dp),
        cw,
        (64.0 * dp).round(),
    );
    if bar_k > 0.01 && is_visible(bar_tile, clip) {
        dl.fill_rect(bar_tile, alpha_scale(card_bg, bar_k));
        let pct = if t.storage_total_gb > 0 {
            (t.storage_used_gb as f32 / t.storage_total_gb as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let anim_pct = pct * app.storage_fill.value();
        let lbl = format!(
            "DATA PARTITION UTILIZATION — {} GB / {} GB ({:.0}%)",
            t.storage_used_gb,
            t.storage_total_gb,
            pct * 100.0
        );
        dl.draw_text(
            &truncate_to_width(
                &lbl,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                cw - 28.0 * dp,
            ),
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, bar_k),
        );
        let track = Rect::new(
            bar_tile.x + 14.0 * dp,
            bar_tile.y + 40.0 * dp,
            bar_tile.w - 28.0 * dp,
            (6.0 * dp).round(),
        );
        dl.fill_rect(track, alpha_scale(pal.layer_02, bar_k));
        dl.fill_rect(
            Rect::new(track.x, track.y, track.w * anim_pct, track.h),
            alpha_scale(pal.interactive, bar_k),
        );
        hits.push((
            clip_rect(bar_tile, clip),
            UiAction::DrillDown {
                tab: NavTab::Files,
                root_subtab: None,
                slots_subtab: None,
                files_subtab: Some(FilesSubtab::StorageWorlds),
            },
        ));
    }
    y += bar_tile.h + 20.0 * dp;

    let btn_h = (48.0 * dp).round();
    let btn_gap = (8.0 * dp).round();
    let btn_w = if cw >= 420.0 * dp {
        ((cw - btn_gap) * 0.5).min(260.0 * dp)
    } else {
        (cw - btn_gap) * 0.5
    };
    let (btn_slide, btn_fade) = part_curve(ss, 5);
    let btn_part_y = btn_slide * (140.0 * dp);
    let b1 = Rect::new(
        x0 - btn_slide * (vp.w * 0.72 + 40.0 * dp),
        y + btn_part_y,
        btn_w,
        btn_h,
    );
    let b2 = Rect::new(
        x0 + btn_w + btn_gap + btn_slide * (vp.w * 0.72 + 40.0 * dp),
        y + btn_part_y,
        btn_w,
        btn_h,
    );
    if btn_fade > 0.01 {
        draw_carbon_button(
            dl,
            app,
            b1,
            s.inspect_modules,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.interactive, btn_fade),
            alpha_scale(pal.interactive_hover, btn_fade),
            alpha_scale(pal.text_on_color, btn_fade),
            dp,
            clip,
            hits,
            UiAction::SelectTab(NavTab::Modules),
        );
        draw_carbon_button(
            dl,
            app,
            b2,
            s.open_system,
            CarbonIcon::Settings,
            alpha_scale(pal.button_secondary, btn_fade),
            alpha_scale(pal.layer_hover, btn_fade),
            alpha_scale(pal.text_on_color, btn_fade),
            dp,
            clip,
            hits,
            UiAction::SelectTab(NavTab::System),
        );
    }
    y += btn_h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

fn root_eyebrow_label(app: &AuraApp) -> &'static str {
    let caps = &app.root_schema.capabilities;
    match caps.variant {
        Some(RootVariant::AuraSuNative) => "AURA-SU · NATIVE GKI 2.0",
        Some(RootVariant::KitsuneMask) => "MAGISK · KITSUNE MASK",
        Some(RootVariant::MagiskAlpha) => "MAGISK · ALPHA",
        Some(RootVariant::MagiskCanary) => "MAGISK · CANARY",
        Some(RootVariant::MagiskOfficial) => "MAGISK · OFFICIAL",
        Some(RootVariant::SukiSuUltra) if caps.susfs_detected => "SUKISU ULTRA · SUSFS",
        Some(RootVariant::SukiSuUltra) => "SUKISU ULTRA",
        Some(RootVariant::KernelSuNext) if caps.susfs_detected => "KERNELSU NEXT · SUSFS",
        Some(RootVariant::KernelSuNext) => "KERNELSU NEXT",
        Some(RootVariant::KernelSuOfficial) if caps.susfs_detected => "KERNELSU · SUSFS",
        Some(RootVariant::KernelSuOfficial) => "KERNELSU",
        Some(RootVariant::APatch) => "APATCH · KERNELPATCH",
        Some(RootVariant::RecoveryOffline) => "RECOVERY OFFLINE",
        Some(RootVariant::Unrooted) | None => match caps.family {
            Some(RootFamily::AuraSu) => "AURA-SU",
            Some(RootFamily::Magisk) => "MAGISK",
            Some(RootFamily::KernelSu) => "KERNELSU",
            Some(RootFamily::APatch) => "APATCH",
            _ => app.strings().root_eyebrow,
        },
    }
}

fn context_badge_label(ctx: ExecutionContext) -> &'static str {
    match ctx {
        ExecutionContext::BootedAndroid => "BOOTED ANDROID",
        ExecutionContext::CustomRecovery => "CUSTOM RECOVERY",
        ExecutionContext::LocalhostWebUi => "LOCALHOST WEBUI",
        ExecutionContext::DesktopSimulator => "SIMULATOR",
    }
}

fn app_list_mode_label(mode: AppListMode) -> &'static str {
    match mode {
        AppListMode::MagiskDenyList => "DENYLIST",
        AppListMode::MagiskSuList => "SULIST",
        AppListMode::KernelSuAppProfiles => "APP PROFILES",
        AppListMode::APatchExcludeList => "EXCLUDE LIST",
    }
}

pub(crate) fn badge_colors(tone: BadgeTone, pal: Palette) -> (Rgba, Rgba) {
    match tone {
        BadgeTone::Neutral => (pal.layer_02, pal.text_secondary),
        BadgeTone::Info => (pal.interactive.with_alpha(44), pal.link_primary),
        BadgeTone::Success => (pal.support_success.with_alpha(46), pal.support_success),
        BadgeTone::Warning => {
            if pal.background.r > 180 {
                (ibm::YELLOW_30.with_alpha(56), Rgba::rgb(0x68, 0x4E, 0x00))
            } else {
                (pal.support_warning.with_alpha(48), pal.support_warning)
            }
        }
        BadgeTone::Danger => (pal.support_error.with_alpha(48), pal.support_error),
    }
}

fn render_su_manager_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.su_manager_modal_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let interactive = app.su_manager_modal_open && !app.screensaver_active && ss < 0.25;
    if interactive {
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    // Translucent dark Carbon modal scrim
    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = (248.0 * dp).round();
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    // Crisp 3dp IBM Red 60 rail along top edge (matching CONFIRM EXIT)
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(ibm::RED_60, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Shield,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(ibm::RED_50, k),
    );
    dl.draw_text(
        s.su_manager_modal_eyebrow,
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(ibm::RED_50, k),
    );

    dl.draw_text(
        &truncate_to_width(
            s.su_manager_modal_title,
            FontFace::PlexSansLight,
            (22.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (22.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    let method = app.root_schema.capabilities.display_root_method();
    let body = format!(
        "{}{method}{}",
        s.su_manager_modal_body_prefix, s.su_manager_modal_body_suffix
    );
    draw_text_wrapped_dl(
        dl,
        &body,
        card.x + pad,
        card.y + 88.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(4),
    );

    // Authentic IBM Carbon Modal flush 50/50 footer buttons (identical to CONFIRM EXIT)
    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelSuManagerTakeover,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.su_manager_confirm,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, k),
            alpha_scale(ibm::RED_50, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmSuManagerTakeover,
        );
    }
}

fn render_root_confirm_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let ss = app.screensaver_choreo.value().clamp(0.0, 1.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    let k = app.root_confirm_anim.value().clamp(0.0, 1.0) * ss_alpha;
    if k <= 0.01 {
        return;
    }
    let Some((_, title, prompt)) = &app.pending_confirm_action else {
        return;
    };
    let interactive = !app.screensaver_active && ss < 0.25;
    if interactive {
        hits.clear();
    }

    let m = app.metrics;
    let dp = m.dp;
    let w = m.width as f32;
    let h = m.height as f32;
    let s = app.strings();

    dl.fill_rect(
        Rect::new(0.0, 0.0, w, h),
        alpha_scale(ibm::GRAY_100.with_alpha(198), k),
    );

    let modal_w = (w - 36.0 * dp).min(420.0 * dp);
    let modal_h = (224.0 * dp).round();
    let mx = ((w - modal_w) * 0.5).round();
    let my = ((h - modal_h) * 0.5).round() + (1.0 - k) * (20.0 * dp) + ss * (32.0 * dp);
    let card = Rect::new(mx, my, modal_w, modal_h);

    let bg = if app.theme.is_dark() {
        ibm::GRAY_90
    } else {
        ibm::WHITE
    };
    dl.fill_rect(card, alpha_scale(bg, k));
    dl.stroke_rect(
        card,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, k * 0.9),
    );
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(pal.support_warning, k),
    );

    let pad = 20.0 * dp;
    let isz = (18.0 * dp).round();
    draw_icon(
        dl,
        CarbonIcon::Shield,
        card.x + pad,
        card.y + 20.0 * dp,
        isz,
        alpha_scale(pal.support_warning, k),
    );
    dl.draw_text(
        &s.confirm_action_title.to_uppercase(),
        card.x + pad + isz + 10.0 * dp,
        card.y + 22.0 * dp,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.support_warning, k),
    );

    dl.draw_text(
        &truncate_to_width(
            title,
            FontFace::PlexSansLight,
            (20.0 * dp).round(),
            card.w - pad * 2.0,
        ),
        card.x + pad,
        card.y + 52.0 * dp,
        FontFace::PlexSansLight,
        (20.0 * dp).round(),
        alpha_scale(pal.text_primary, k),
    );

    draw_text_wrapped_dl(
        dl,
        prompt,
        card.x + pad,
        card.y + 86.0 * dp,
        card.w - pad * 2.0,
        FontFace::PlexSansRegular,
        (13.5 * dp).round(),
        alpha_scale(pal.text_secondary, k),
        Some(3),
    );

    let btn_h = (52.0 * dp).round();
    let btn_y = card.y + card.h - btn_h;
    let half_w = (card.w * 0.5).floor();
    let cancel_rect = Rect::new(card.x, btn_y, half_w, btn_h);
    let confirm_rect = Rect::new(card.x + half_w, btn_y, card.w - half_w, btn_h);
    let modal_clip = (0.0, h);

    if interactive {
        draw_carbon_button(
            dl,
            app,
            cancel_rect,
            s.cancel,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, k),
            alpha_scale(pal.layer_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::CancelConfirmSettingAction,
        );
        draw_carbon_button(
            dl,
            app,
            confirm_rect,
            s.confirm_action_btn,
            CarbonIcon::Checkmark,
            alpha_scale(pal.interactive, k),
            alpha_scale(pal.interactive_hover, k),
            alpha_scale(pal.text_on_color, k),
            dp,
            modal_clip,
            hits,
            UiAction::ConfirmSettingAction,
        );
    }
}

fn render_root(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let (s_slide, ss_alpha) = part_curve(ss, 1);
    let part_l = -s_slide * (vp.w * 0.78 + 48.0 * dp);
    let part_r = s_slide * (vp.w * 0.78 + 48.0 * dp);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);
    let schema = &app.root_schema;

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::Root,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        root_eyebrow_label(app),
        s.root_title,
        s.root_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);

    // Honest locked-bootloader notice (ONLY rendered when write_guard_active == true).
    if app.runtime_state.write_guard_active {
        let lock_h = (84.0 * dp).round();
        let lock_card = Rect::new(x0, y, cw, lock_h);
        if ss_alpha > 0.01 && is_visible(lock_card, clip) {
            let (wbg, wfg) = badge_colors(BadgeTone::Warning, pal);
            dl.fill_rect(lock_card, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(lock_card, (1.0 * dp).max(1.0), alpha_scale(wfg, ss_alpha));
            dl.fill_rect(
                Rect::new(lock_card.x, lock_card.y, (3.0 * dp).round(), lock_card.h),
                alpha_scale(wfg, ss_alpha),
            );
            let badge = s.locked_bl_write_guard_badge;
            let bw = measure_text(badge, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 16.0 * dp;
            draw_carbon_tag(
                dl,
                Rect::new(
                    lock_card.x + 14.0 * dp,
                    lock_card.y + 12.0 * dp,
                    bw,
                    (20.0 * dp).round(),
                ),
                badge,
                alpha_scale(wbg, ss_alpha),
                alpha_scale(wfg, ss_alpha),
                dp,
            );
            draw_text_wrapped_dl(
                dl,
                s.locked_bl_avb_reason,
                lock_card.x + 14.0 * dp,
                lock_card.y + 40.0 * dp,
                (cw - 28.0 * dp).max(120.0),
                FontFace::PlexSansRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
                Some(2),
            );
        }
        y += lock_h + 12.0 * dp;
    }

    // Honest UAPI v1 trust mode pill (ONLY rendered when trust_mode_badge is explicitly populated).
    if let Some(ref trust_badge) = app.runtime_state.trust_mode_badge {
        let strip_h = (36.0 * dp).round();
        let strip = Rect::new(x0, y, cw, strip_h);
        if ss_alpha > 0.01 && is_visible(strip, clip) {
            let tone = if trust_badge.contains("CUSTOM ATTESTATION") {
                BadgeTone::Warning
            } else if app.runtime_state.uapi_connected {
                BadgeTone::Success
            } else {
                BadgeTone::Info
            };
            let (tbg, tfg) = badge_colors(tone, pal);
            dl.fill_rect(strip, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(
                strip,
                (1.0 * dp).max(1.0),
                alpha_scale(pal.border_subtle, ss_alpha),
            );
            let bw = measure_text(trust_badge, FontFace::PlexMonoRegular, (9.5 * dp).round())
                + 16.0 * dp;
            draw_carbon_tag(
                dl,
                Rect::new(
                    strip.x + 10.0 * dp,
                    strip.y + (strip_h - (20.0 * dp).round()) * 0.5,
                    bw,
                    (20.0 * dp).round(),
                ),
                trust_badge,
                alpha_scale(tbg, ss_alpha),
                alpha_scale(tfg, ss_alpha),
                dp,
            );
            let conn_lbl = if app.runtime_state.uapi_connected {
                s.uapi_connected_label
            } else {
                s.uapi_offline_label
            };
            let detail = format!(
                "{} · {} · VFS {} · UID {}",
                s.uapi_engine_label,
                conn_lbl,
                app.runtime_state.uapi_active_vfs_rules,
                app.runtime_state.uapi_active_grants
            );
            let detail_x = strip.x + 18.0 * dp + bw;
            let detail_max_w = (strip.x + strip.w - detail_x - 10.0 * dp).max(60.0);
            let detail_fit = truncate_to_width(
                &detail,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                detail_max_w,
            );
            dl.draw_text(
                &detail_fit,
                detail_x,
                strip.y + (strip_h - (11.0 * dp).round()) * 0.5,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
        }
        y += strip_h + 12.0 * dp;
    }

    // Custom Recovery: SU / Root management requires booted Android — show clean empty notice.
    if schema.context == ExecutionContext::CustomRecovery {
        let nk = stagger_progress(vt, 1, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let card_h = (156.0 * dp).round();
        let r = Rect::new(x0 + part_l, y, cw, card_h);
        if nk > 0.01 && is_visible(r, clip) {
            let (_, warn_fg) = badge_colors(BadgeTone::Warning, pal);
            dl.fill_rect(r, alpha_scale(card_bg, nk));
            dl.stroke_rect(r, (1.0 * dp).max(1.0), alpha_scale(pal.border_subtle, nk));
            dl.fill_rect(
                Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                alpha_scale(warn_fg, nk),
            );
            let isz = (18.0 * dp).round();
            draw_icon(
                dl,
                CarbonIcon::Shield,
                r.x + 18.0 * dp,
                r.y + 18.0 * dp,
                isz,
                alpha_scale(warn_fg, nk),
            );
            dl.draw_text(
                s.root_recovery_eyebrow,
                r.x + 18.0 * dp + isz + 10.0 * dp,
                r.y + 20.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(warn_fg, nk),
            );
            dl.draw_text(
                &truncate_to_width(
                    s.root_recovery_title,
                    FontFace::PlexSansLight,
                    (19.0 * dp).round(),
                    r.w - 36.0 * dp,
                ),
                r.x + 18.0 * dp,
                r.y + 48.0 * dp,
                FontFace::PlexSansLight,
                (19.0 * dp).round(),
                alpha_scale(pal.text_primary, nk),
            );
            draw_text_wrapped_dl(
                dl,
                s.root_recovery_body,
                r.x + 18.0 * dp,
                r.y + 82.0 * dp,
                r.w - 36.0 * dp,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                alpha_scale(pal.text_secondary, nk),
                Some(3),
            );
        }
        y += card_h + (12.0 * dp).round();

        // Companion IBM Carbon info card: AURA-SU universal root patching & switching (local or Online Hub)
        let ak = stagger_progress(vt, 2, 0.06, 0.52, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let aurasu_h = (216.0 * dp).round();
        let r2 = Rect::new(x0 + part_r, y, cw, aurasu_h);
        if ak > 0.01 && is_visible(r2, clip) {
            dl.fill_rect(r2, alpha_scale(card_bg, ak));
            dl.stroke_rect(r2, (1.0 * dp).max(1.0), alpha_scale(pal.border_subtle, ak));
            dl.fill_rect(
                Rect::new(r2.x, r2.y, (3.0 * dp).round(), r2.h),
                alpha_scale(pal.interactive, ak),
            );
            let isz = (18.0 * dp).round();
            draw_icon(
                dl,
                CarbonIcon::Install,
                r2.x + 18.0 * dp,
                r2.y + 18.0 * dp,
                isz,
                alpha_scale(pal.interactive, ak),
            );
            dl.draw_text(
                s.root_recovery_aurasu_eyebrow,
                r2.x + 18.0 * dp + isz + 10.0 * dp,
                r2.y + 20.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.interactive, ak),
            );
            dl.draw_text(
                &truncate_to_width(
                    s.root_recovery_aurasu_title,
                    FontFace::PlexSansLight,
                    (19.0 * dp).round(),
                    r2.w - 36.0 * dp,
                ),
                r2.x + 18.0 * dp,
                r2.y + 48.0 * dp,
                FontFace::PlexSansLight,
                (19.0 * dp).round(),
                alpha_scale(pal.text_primary, ak),
            );
            draw_text_wrapped_dl(
                dl,
                s.root_recovery_aurasu_body,
                r2.x + 18.0 * dp,
                r2.y + 82.0 * dp,
                r2.w - 36.0 * dp,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                alpha_scale(pal.text_secondary, ak),
                Some(3),
            );
            let btn_h = (44.0 * dp).round();
            let btn_rect = Rect::new(
                r2.x + 18.0 * dp,
                r2.y + r2.h - btn_h - 16.0 * dp,
                (r2.w - 36.0 * dp).min(300.0 * dp),
                btn_h,
            );
            draw_carbon_button(
                dl,
                app,
                btn_rect,
                s.root_recovery_open_installer,
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ak),
                alpha_scale(pal.interactive_hover, ak),
                alpha_scale(pal.text_on_color, ak),
                dp,
                clip,
                hits,
                UiAction::SelectTab(NavTab::Rescue),
            );
        }
        return (y + aurasu_h + pad) - (vp.y - scroll_y);
    }

    // Companion mode under another Android root manager: keep Root tab empty until user confirms takeover.
    if app.root_requires_manager_takeover() {
        return (y + pad) - (vp.y - scroll_y);
    }

    // Honest Carbon 3-tab sub-bar inside Root: Controls | Grants | AURA Tune
    y = crate::renderer_root_su::draw_root_subtab_bar(
        dl, app, pal, x0, y, cw, dp, clip, ss_alpha, hits,
    );
    if app.root_subtab == crate::grants_ui::RootSubtab::Grants {
        return crate::renderer_root_su::render_root_grants(
            dl, app, pal, x0, y, cw, scroll_y, vp.y, card_bg, dp, clip, ss_alpha, hits,
        );
    }
    if app.root_subtab == crate::grants_ui::RootSubtab::Tune {
        return crate::renderer_root_su::render_root_tune(
            dl, app, pal, x0, y, cw, scroll_y, vp.y, card_bg, dp, clip, ss_alpha, hits,
        );
    }
    if app.root_subtab == crate::grants_ui::RootSubtab::Vault {
        return crate::renderer_root_su::render_root_vault(
            dl, app, pal, x0, y, cw, scroll_y, vp.y, card_bg, dp, clip, ss_alpha, hits,
        );
    }

    // 1. Capability summary strip (Backend/Version, Context, KMI/GKI 2.0)
    let sum_cols = if m.grid_cols >= 3 { 3 } else { 2 };
    let gap = (4.0 * dp).round();
    let tile_w = (cw - gap * (sum_cols as f32 - 1.0)) / sum_cols as f32;
    let tile_h = (66.0 * dp).round();
    let backend_ver = if schema.capabilities.version_name.is_empty() {
        "UNROOTED".to_string()
    } else {
        schema.capabilities.version_name.clone()
    };
    let kmi_val =
        schema
            .capabilities
            .kmi_string
            .as_deref()
            .unwrap_or(if schema.capabilities.is_gki2 {
                "GKI 2.0"
            } else {
                "Legacy / N/A"
            });
    let summary_tiles = [
        ("ROOT BACKEND", backend_ver, pal.interactive),
        (
            "CONTEXT",
            context_badge_label(schema.context).to_string(),
            if schema.context == ExecutionContext::CustomRecovery {
                pal.support_warning
            } else {
                pal.support_success
            },
        ),
        (
            "KMI / KERNEL",
            kmi_val.to_string(),
            if schema.capabilities.is_gki2 {
                pal.link_primary
            } else {
                pal.text_helper
            },
        ),
    ];
    for (idx, (lbl, val, accent)) in summary_tiles.iter().enumerate() {
        let tk = stagger_progress(vt, idx + 1, 0.04, 0.50, IbmCurve::ExpressiveEntrance) * ss_alpha;
        let col = idx % sum_cols;
        let row = idx / sum_cols;
        let side_dx = if col == 0 { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (tile_w + gap) + side_dx,
            y + row as f32 * (tile_h + gap),
            tile_w,
            tile_h,
        );
        if tk > 0.01 && is_visible(r, clip) {
            dl.fill_rect(r, alpha_scale(card_bg, tk));
            dl.fill_rect(
                Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                alpha_scale(*accent, tk),
            );
            dl.draw_text(
                lbl,
                r.x + 12.0 * dp,
                r.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, tk),
            );
            dl.draw_text(
                &truncate_to_width(
                    val,
                    FontFace::PlexSansMedium,
                    (14.5 * dp).round(),
                    r.w - 22.0 * dp,
                ),
                r.x + 12.0 * dp,
                r.y + 34.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(pal.text_primary, tk),
            );
        }
    }
    let sum_rows = summary_tiles.len().div_ceil(sum_cols);
    y += sum_rows as f32 * tile_h + (sum_rows.saturating_sub(1)) as f32 * gap + 12.0 * dp;

    // 2. Reboot-required banner if any change requires device restart
    if schema.pending_reboot && ss_alpha > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 + part_l,
            y,
            cw,
            s.reboot_required_banner,
            pal.support_warning,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 10.0 * dp;
    }

    // 3. Status feedback banner
    if let Some(msg) = &app.status_banner
        && ss_alpha > 0.01
    {
        y = draw_inline_notice(
            dl,
            x0 + part_r,
            y,
            cw,
            msg,
            pal.link_primary,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 12.0 * dp;
    }

    if schema.groups.is_empty() && ss_alpha > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 + part_l,
            y,
            cw,
            s.no_root_schema,
            pal.support_info,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 16.0 * dp;
        return (y + scroll_y) - vp.y;
    }

    // 4. Dynamic capability-driven SettingGroups
    let mut anim_step = 4usize;
    for group in &schema.groups {
        let gk = stagger_progress(
            vt,
            anim_step.min(8),
            0.035,
            0.50,
            IbmCurve::ExpressiveEntrance,
        ) * ss_alpha;
        anim_step += 1;

        let hdr_rect = Rect::new(x0 + part_l, y, cw, (38.0 * dp).round());
        if gk > 0.01 && is_visible(hdr_rect, clip) {
            dl.draw_text(
                &truncate_to_width(
                    &group.eyebrow.to_uppercase(),
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    cw,
                ),
                hdr_rect.x,
                y,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.link_primary, gk),
            );
            dl.draw_text(
                &truncate_to_width(
                    &group.title,
                    FontFace::PlexSansMedium,
                    (16.0 * dp).round(),
                    cw,
                ),
                hdr_rect.x,
                y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (16.0 * dp).round(),
                alpha_scale(pal.text_primary, gk),
            );
            dl.fill_rect(
                Rect::new(hdr_rect.x, y + 36.0 * dp, cw * gk, (1.0 * dp).max(1.0)),
                alpha_scale(pal.border_subtle, gk),
            );
        }
        y += 44.0 * dp;

        for (item_idx, item) in group.items.iter().enumerate() {
            let ik = stagger_progress(
                vt,
                anim_step.min(8),
                0.03,
                0.48,
                IbmCurve::ExpressiveEntrance,
            ) * ss_alpha;
            anim_step += 1;
            let side_dx = if item_idx % 2 == 0 { part_l } else { part_r };
            y = render_setting_item_card(
                dl,
                app,
                item,
                schema.context,
                x0 + side_dx,
                y,
                cw,
                pal,
                card_bg,
                dp,
                ik,
                clip,
                hits,
            );
            y += 6.0 * dp;
        }
        y += 14.0 * dp;
    }

    // AURA Ghost Stealth Auditor card (Phase 17)
    let ghost_h = (104.0 * dp).round();
    let ghost_rect = Rect::new(x0, y, cw, ghost_h);
    if ss_alpha > 0.01 && is_visible(ghost_rect, clip) {
        dl.fill_rect(ghost_rect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(ghost_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(ghost_rect.x, ghost_rect.y, (3.0 * dp).round(), ghost_rect.h),
            alpha_scale(pal.support_info, ss_alpha),
        );
        dl.draw_text(
            "AURA Ghost — Read-Only Stealth Auditor",
            ghost_rect.x + 14.0 * dp,
            ghost_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let glines = [
            "Audit  : setns(CLONE_NEWNS) /proc/mounts, maps, props, su",
            "Action : 1-Tap DenyList / SuList / SUSFS / Exclude mapping",
            "CLI    : aura ghost scan|remediate --package <pkg>",
        ];
        let mut gly = ghost_rect.y + 38.0 * dp;
        for line in glines {
            dl.draw_text(
                &truncate_to_width(
                    line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                ghost_rect.x + 14.0 * dp,
                gly,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            gly += 18.0 * dp;
        }
    }
    y += ghost_h + 18.0 * dp;
    (y + scroll_y) - vp.y
}

#[allow(clippy::too_many_arguments)]
fn render_setting_item_card(
    dl: &mut DisplayList,
    app: &AuraApp,
    item: &SettingItem,
    ctx: ExecutionContext,
    x: f32,
    y: f32,
    w: f32,
    pal: Palette,
    card_bg: Rgba,
    dp: f32,
    alpha: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let s = app.strings();
    let ctx_interactive = item.availability.is_interactive_in(ctx);
    let gated_cap = capability_for_setting_key(&item.key);
    let cap_av = gated_cap
        .map(|c| app.capability_availability(c))
        .unwrap_or(CapabilityAvailability::Available);
    let cap_badge = cap_av.badge();
    let interactive = ctx_interactive && cap_badge.is_none();
    let pad_x = 14.0 * dp;
    let desc_lines = wrap_lines(
        &item.description,
        w - pad_x * 2.0,
        FontFace::PlexSansRegular,
        (12.0 * dp).round(),
        Some(2),
    );
    let desc_h = (desc_lines.len().max(1) as f32) * line_height((12.0 * dp).round());

    let expanded = app.expanded_app_list.as_deref() == Some(item.key.as_str());
    let control_h = match &item.control {
        SettingControl::Toggle { .. } => (36.0 * dp).round(),
        SettingControl::Select { options, .. } => {
            let cols = options.len().clamp(1, 3);
            let rows = options.len().div_ceil(cols);
            (rows as f32) * (38.0 * dp).round()
                + (rows.saturating_sub(1) as f32) * (4.0 * dp).round()
        }
        SettingControl::Action { .. } => (44.0 * dp).round(),
        SettingControl::Secret { allow_generate, .. } => {
            if *allow_generate && interactive {
                (76.0 * dp).round()
            } else {
                (34.0 * dp).round()
            }
        }
        SettingControl::AppList { entries, .. } => {
            let base = (44.0 * dp).round();
            if expanded {
                let row_h = (52.0 * dp).round();
                let list_rows = entries.len().min(8);
                base + 8.0 * dp + (list_rows as f32) * (row_h + 2.0 * dp)
            } else {
                base
            }
        }
        SettingControl::ReadOnlyBadge { .. } => (30.0 * dp).round(),
    };

    let card_h = (42.0 * dp + desc_h + 10.0 * dp + control_h + 14.0 * dp).round();
    let card = Rect::new(x, y, w, card_h);
    if alpha <= 0.01 || !is_visible(card, clip) {
        return y + card_h;
    }

    let bg = if interactive {
        card_bg
    } else if cap_badge.is_some() {
        pal.surface_disabled
    } else {
        pal.layer_01.with_alpha(170)
    };
    dl.fill_rect(card, alpha_scale(bg, alpha));
    if cap_badge.is_some() {
        dl.stroke_rect(
            card,
            (1.0 * dp).max(1.0),
            alpha_scale(pal.border_disabled, alpha),
        );
    }

    let rail_color = if !interactive {
        if cap_badge.is_some() {
            pal.text_disabled
        } else {
            pal.text_helper
        }
    } else {
        match &item.control {
            SettingControl::Toggle { value: true } => pal.support_success,
            SettingControl::Action {
                destructive: true, ..
            } => pal.support_error,
            SettingControl::ReadOnlyBadge { tone, .. } => badge_colors(*tone, pal).1,
            _ => pal.interactive,
        }
    };
    dl.fill_rect(
        Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
        alpha_scale(rail_color, alpha),
    );

    // Status tags (top-right): availability + reboot requirement
    let mut tag_right = card.x + card.w - pad_x;
    if item.reboot != RebootRequirement::None {
        let lbl = match item.reboot {
            RebootRequirement::Required => "REBOOT",
            RebootRequirement::Recommended => "REBOOT REC",
            RebootRequirement::None => "",
        };
        let tw = (measure_text(lbl, FontFace::PlexMonoRegular, (10.5 * dp).round()) + 14.0 * dp)
            .max(66.0 * dp);
        let tr = Rect::new(tag_right - tw, card.y + 10.0 * dp, tw, (20.0 * dp).round());
        draw_carbon_tag(
            dl,
            tr,
            lbl,
            alpha_scale(pal.support_warning.with_alpha(44), alpha),
            alpha_scale(pal.support_warning, alpha),
            dp,
        );
        tag_right -= tw + 6.0 * dp;
    }
    if !interactive {
        let (lbl, tbg, tfg) = if let Some(b) = cap_badge {
            let (bg, fg) = capability_badge_colors(b, pal);
            (b.label(), bg, fg)
        } else {
            let txt = match item.availability {
                SettingAvailability::BootmodeOnly => s.bootmode_only_badge,
                SettingAvailability::RecoveryOnly => s.recovery_only_badge,
                SettingAvailability::Available => "",
            };
            (txt, pal.layer_02, pal.text_helper)
        };
        if !lbl.is_empty() {
            let tw = (measure_text(lbl, FontFace::PlexMonoRegular, (10.5 * dp).round())
                + 14.0 * dp)
                .max(82.0 * dp);
            let tr = Rect::new(tag_right - tw, card.y + 10.0 * dp, tw, (20.0 * dp).round());
            draw_carbon_tag(
                dl,
                tr,
                lbl,
                alpha_scale(tbg, alpha),
                alpha_scale(tfg, alpha),
                dp,
            );
            tag_right -= tw + 6.0 * dp;
        }
    }

    let title_max_w = (tag_right - (card.x + pad_x) - 8.0 * dp).max(80.0 * dp);
    let title_sz = (14.5 * dp).round();
    dl.draw_text(
        &truncate_to_width(&item.title, FontFace::PlexSansMedium, title_sz, title_max_w),
        card.x + pad_x,
        card.y + 12.0 * dp,
        FontFace::PlexSansMedium,
        title_sz,
        alpha_scale(
            if interactive {
                pal.text_primary
            } else {
                pal.text_secondary
            },
            alpha,
        ),
    );

    let mut cy = card.y + 38.0 * dp;
    for line in desc_lines {
        dl.draw_text(
            &line,
            card.x + pad_x,
            cy,
            FontFace::PlexSansRegular,
            (12.0 * dp).round(),
            alpha_scale(pal.text_secondary, alpha),
        );
        cy += line_height((12.0 * dp).round());
    }
    cy += 10.0 * dp;

    let ctrl_w = w - pad_x * 2.0;
    match &item.control {
        SettingControl::Toggle { value } => {
            let row = Rect::new(card.x + pad_x, cy, ctrl_w, (36.0 * dp).round());
            let action = UiAction::ApplySetting {
                key: item.key.clone(),
                value: SettingValue::Bool(!*value),
            };
            let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
            dl.fill_rect(
                row,
                alpha_scale(
                    if pressed {
                        pal.layer_hover
                    } else {
                        pal.layer_02
                    },
                    alpha,
                ),
            );

            let state_lbl = if *value { "ENABLED" } else { "DISABLED" };
            dl.draw_text(
                state_lbl,
                row.x + 12.0 * dp,
                row.y + 11.0 * dp,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(
                    if *value && interactive {
                        pal.support_success
                    } else {
                        pal.text_secondary
                    },
                    alpha,
                ),
            );

            let sw_w = (48.0 * dp).round();
            let sw_h = (22.0 * dp).round();
            let sw_x = row.x + row.w - sw_w - 10.0 * dp;
            let sw_y = row.y + ((row.h - sw_h) * 0.5).round();
            let track_col = if !interactive {
                pal.border_subtle
            } else if *value {
                pal.support_success
            } else {
                pal.border_strong
            };
            dl.fill_rect(
                Rect::new(sw_x, sw_y, sw_w, sw_h),
                alpha_scale(track_col, alpha),
            );
            let knob_sz = (16.0 * dp).round();
            let knob_x = if *value {
                sw_x + sw_w - knob_sz - 3.0 * dp
            } else {
                sw_x + 3.0 * dp
            };
            dl.fill_rect(
                Rect::new(knob_x, sw_y + 3.0 * dp, knob_sz, knob_sz),
                alpha_scale(pal.text_on_color, alpha),
            );

            if interactive {
                hits.push((clip_rect(row, clip), action));
            } else if let Some(cap_id) = gated_cap
                && cap_badge.is_some()
            {
                hits.push((
                    clip_rect(row, clip),
                    UiAction::DisabledCapabilityTap {
                        capability: cap_id,
                        control_label: item.title.clone(),
                    },
                ));
            }
        }
        SettingControl::Select { value, options } => {
            let cols = options.len().clamp(1, 3);
            let gap = (4.0 * dp).round();
            let ow = (ctrl_w - gap * (cols as f32 - 1.0)) / cols as f32;
            let oh = (38.0 * dp).round();
            for (idx, opt) in options.iter().enumerate() {
                let col = idx % cols;
                let row = idx / cols;
                let r = Rect::new(
                    card.x + pad_x + col as f32 * (ow + gap),
                    cy + row as f32 * (oh + gap),
                    ow,
                    oh,
                );
                let active = *value == opt.id;
                let action = UiAction::ApplySetting {
                    key: item.key.clone(),
                    value: SettingValue::String(opt.id.clone()),
                };
                let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
                let bg = if !interactive {
                    pal.layer_02
                } else if pressed {
                    pal.layer_hover
                } else if active {
                    pal.interactive
                } else {
                    pal.layer_02
                };
                dl.fill_rect(r, alpha_scale(bg, alpha));
                let lsz = (12.0 * dp).round();
                let lbl =
                    truncate_to_width(&opt.label, FontFace::PlexSansMedium, lsz, r.w - 14.0 * dp);
                let tw = measure_text(&lbl, FontFace::PlexSansMedium, lsz);
                dl.draw_text(
                    &lbl,
                    r.x + ((r.w - tw) * 0.5).max(6.0 * dp),
                    r.y + ((r.h - lsz * 1.2) * 0.5).round(),
                    FontFace::PlexSansMedium,
                    lsz,
                    alpha_scale(
                        if active && interactive {
                            pal.text_on_color
                        } else if interactive {
                            pal.text_primary
                        } else {
                            pal.text_helper
                        },
                        alpha,
                    ),
                );
                if interactive {
                    hits.push((clip_rect(r, clip), action));
                } else if let Some(cap_id) = gated_cap
                    && cap_badge.is_some()
                {
                    hits.push((
                        clip_rect(r, clip),
                        UiAction::DisabledCapabilityTap {
                            capability: cap_id,
                            control_label: item.title.clone(),
                        },
                    ));
                }
            }
        }
        SettingControl::Action {
            button_label,
            destructive,
            confirm_prompt,
        } => {
            let btn = Rect::new(
                card.x + pad_x,
                cy,
                ctrl_w.min(300.0 * dp),
                (44.0 * dp).round(),
            );
            if interactive {
                let action = if let Some(prompt) = confirm_prompt {
                    UiAction::RequestConfirmSettingAction {
                        key: item.key.clone(),
                        title: item.title.clone(),
                        prompt: prompt.clone(),
                    }
                } else {
                    UiAction::ApplySetting {
                        key: item.key.clone(),
                        value: SettingValue::Trigger,
                    }
                };
                let (bg, pressed_bg) = if *destructive {
                    (pal.button_danger, ibm::RED_50)
                } else {
                    (pal.interactive, pal.interactive_hover)
                };
                draw_carbon_button(
                    dl,
                    app,
                    btn,
                    button_label,
                    if *destructive {
                        CarbonIcon::Warning
                    } else {
                        CarbonIcon::ArrowRight
                    },
                    alpha_scale(bg, alpha),
                    alpha_scale(pressed_bg, alpha),
                    alpha_scale(pal.text_on_color, alpha),
                    dp,
                    clip,
                    hits,
                    action,
                );
            } else if let (Some(cap_id), Some(badge)) = (gated_cap, cap_badge) {
                draw_disabled_carbon_button(
                    dl,
                    btn,
                    button_label,
                    badge,
                    cap_id,
                    pal,
                    dp,
                    alpha,
                    clip,
                    hits,
                );
            } else {
                dl.fill_rect(btn, alpha_scale(pal.layer_02, alpha));
                dl.draw_text(
                    &truncate_to_width(
                        button_label,
                        FontFace::PlexSansRegular,
                        (13.0 * dp).round(),
                        btn.w - 24.0 * dp,
                    ),
                    btn.x + 14.0 * dp,
                    btn.y + 13.0 * dp,
                    FontFace::PlexSansRegular,
                    (13.0 * dp).round(),
                    alpha_scale(pal.text_helper, alpha),
                );
            }
        }
        SettingControl::Secret {
            configured,
            masked_preview,
            allow_generate,
        } => {
            let preview_rect = Rect::new(card.x + pad_x, cy, ctrl_w, (34.0 * dp).round());
            dl.fill_rect(preview_rect, alpha_scale(pal.layer_02, alpha));
            dl.draw_text(
                &truncate_to_width(
                    masked_preview,
                    FontFace::PlexMonoRegular,
                    (12.0 * dp).round(),
                    ctrl_w - 96.0 * dp,
                ),
                preview_rect.x + 12.0 * dp,
                preview_rect.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (12.0 * dp).round(),
                alpha_scale(
                    if *configured {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    alpha,
                ),
            );
            let status_lbl = if *configured { "SET" } else { "UNSET" };
            let (tbg, tfg) = badge_colors(
                if *configured {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
                pal,
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    preview_rect.x + preview_rect.w - 64.0 * dp,
                    preview_rect.y + 7.0 * dp,
                    56.0 * dp,
                    (20.0 * dp).round(),
                ),
                status_lbl,
                alpha_scale(tbg, alpha),
                alpha_scale(tfg, alpha),
                dp,
            );

            if *allow_generate && interactive {
                let btn = Rect::new(
                    card.x + pad_x,
                    cy + 38.0 * dp,
                    ctrl_w.min(260.0 * dp),
                    (38.0 * dp).round(),
                );
                draw_carbon_button(
                    dl,
                    app,
                    btn,
                    s.secret_rotate_btn,
                    CarbonIcon::Shield,
                    alpha_scale(pal.button_secondary, alpha),
                    alpha_scale(pal.layer_hover, alpha),
                    alpha_scale(pal.text_on_color, alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::ApplySetting {
                        key: item.key.clone(),
                        value: SettingValue::SecretRotate {
                            new_secret: String::new(),
                        },
                    },
                );
            }
        }
        SettingControl::AppList {
            mode,
            selected_count,
            entries,
        } => {
            let hdr = Rect::new(card.x + pad_x, cy, ctrl_w, (44.0 * dp).round());
            dl.fill_rect(hdr, alpha_scale(pal.layer_02, alpha));
            let mode_lbl = format!(
                "{} · {}/{} SELECTED",
                app_list_mode_label(*mode),
                selected_count,
                entries.len()
            );
            dl.draw_text(
                &truncate_to_width(
                    &mode_lbl,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    hdr.w - 150.0 * dp,
                ),
                hdr.x + 12.0 * dp,
                hdr.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_primary, alpha),
            );

            let exp_btn = Rect::new(
                hdr.x + hdr.w - 134.0 * dp,
                hdr.y + 4.0 * dp,
                130.0 * dp,
                (36.0 * dp).round(),
            );
            if let (Some(cap_id), Some(badge)) = (gated_cap, cap_badge) {
                let dis_tag_w =
                    (measure_text(badge.label(), FontFace::PlexMonoRegular, (9.5 * dp).round())
                        + 18.0 * dp)
                        .max(92.0 * dp);
                let dis_btn = Rect::new(
                    hdr.x + hdr.w - dis_tag_w - 8.0 * dp,
                    hdr.y + 6.0 * dp,
                    dis_tag_w,
                    (32.0 * dp).round(),
                );
                let (tbg, tfg) = capability_badge_colors(badge, pal);
                draw_carbon_tag(
                    dl,
                    dis_btn,
                    badge.label(),
                    alpha_scale(tbg, alpha),
                    alpha_scale(tfg, alpha),
                    dp,
                );
                hits.push((
                    clip_rect(hdr, clip),
                    UiAction::DisabledCapabilityTap {
                        capability: cap_id,
                        control_label: item.title.clone(),
                    },
                ));
            } else {
                draw_carbon_button(
                    dl,
                    app,
                    exp_btn,
                    if expanded {
                        s.app_list_collapse
                    } else {
                        s.app_list_manage
                    },
                    CarbonIcon::ChevronRight,
                    alpha_scale(pal.button_secondary, alpha),
                    alpha_scale(pal.layer_hover, alpha),
                    alpha_scale(pal.text_on_color, alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::ToggleAppListExpanded(item.key.clone()),
                );
            }

            if expanded {
                let mut ry = cy + hdr.h + 8.0 * dp;
                let row_h = (52.0 * dp).round();
                for entry in entries.iter().take(8) {
                    let row = Rect::new(card.x + pad_x, ry, ctrl_w, row_h);
                    if is_visible(row, clip) {
                        let action = UiAction::ApplySetting {
                            key: item.key.clone(),
                            value: SettingValue::AppToggle {
                                package_name: entry.package_name.clone(),
                                enabled: !entry.selected,
                            },
                        };
                        let pressed = interactive && app.pressed_action.as_ref() == Some(&action);
                        dl.fill_rect(
                            row,
                            alpha_scale(
                                if pressed {
                                    pal.layer_hover
                                } else {
                                    pal.layer_02
                                },
                                alpha,
                            ),
                        );
                        if entry.selected {
                            dl.fill_rect(
                                Rect::new(row.x, row.y, (3.0 * dp).round(), row.h),
                                alpha_scale(pal.support_success, alpha),
                            );
                        }
                        dl.draw_text(
                            &truncate_to_width(
                                &entry.label,
                                FontFace::PlexSansMedium,
                                (13.0 * dp).round(),
                                row.w - 100.0 * dp,
                            ),
                            row.x + 12.0 * dp,
                            row.y + 8.0 * dp,
                            FontFace::PlexSansMedium,
                            (13.0 * dp).round(),
                            alpha_scale(pal.text_primary, alpha),
                        );
                        let sub = if let Some(prof) = &entry.profile_summary {
                            format!("{} · {}", entry.package_name, prof)
                        } else {
                            format!("{} · uid {}", entry.package_name, entry.uid)
                        };
                        dl.draw_text(
                            &truncate_to_width(
                                &sub,
                                FontFace::PlexMonoRegular,
                                (10.5 * dp).round(),
                                row.w - 100.0 * dp,
                            ),
                            row.x + 12.0 * dp,
                            row.y + 28.0 * dp,
                            FontFace::PlexMonoRegular,
                            (10.5 * dp).round(),
                            alpha_scale(pal.text_secondary, alpha),
                        );

                        let tag_lbl = if entry.selected { "ACTIVE" } else { "OFF" };
                        let (tbg, tfg) = badge_colors(
                            if entry.selected {
                                BadgeTone::Success
                            } else {
                                BadgeTone::Neutral
                            },
                            pal,
                        );
                        draw_carbon_tag(
                            dl,
                            Rect::new(
                                row.x + row.w - 72.0 * dp,
                                row.y + 15.0 * dp,
                                62.0 * dp,
                                (22.0 * dp).round(),
                            ),
                            tag_lbl,
                            alpha_scale(tbg, alpha),
                            alpha_scale(tfg, alpha),
                            dp,
                        );

                        if interactive {
                            hits.push((clip_rect(row, clip), action));
                        }
                    }
                    ry += row_h + 2.0 * dp;
                }
            }
        }
        SettingControl::ReadOnlyBadge { value, tone } => {
            let (tbg, tfg) = badge_colors(*tone, pal);
            let sz = (11.0 * dp).round();
            let bw = (measure_text(value, FontFace::PlexMonoRegular, sz) + 20.0 * dp)
                .clamp(84.0 * dp, ctrl_w);
            let badge_rect = Rect::new(card.x + pad_x, cy, bw, (28.0 * dp).round());
            draw_carbon_tag(
                dl,
                badge_rect,
                &truncate_to_width(value, FontFace::PlexMonoRegular, sz, bw - 12.0 * dp),
                alpha_scale(tbg, alpha),
                alpha_scale(tfg, alpha),
                dp,
            );
        }
    }

    y + card_h
}

fn render_modules(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header(
        dl,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "MAGISK / KSU / APATCH",
        s.modules_title,
        s.modules_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );

    y = render_zygote_sync_banner(dl, app, pal, x0, y, cw, card_bg, dp, clip, ss_alpha, hits);
    y = render_temp_root_power_controls(dl, app, pal, x0, y, cw, card_bg, dp, clip, ss_alpha, hits);

    if app.telemetry.modules.is_empty() {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            s.no_modules,
            pal.support_info,
            pal,
            card_bg,
            dp,
            clip,
        );
        return (y + 24.0 * dp + scroll_y) - vp.y;
    }

    let list_w = if m.split_detail {
        (cw * 0.54).round()
    } else {
        cw
    };
    let detail_x = x0 + list_w + 16.0 * dp;
    let detail_w = (cw - list_w - 16.0 * dp).max(120.0);
    let start_y = y;

    let row_h = (74.0 * dp).round();
    for (idx, module) in app.telemetry.modules.iter().enumerate() {
        let rk_in = stagger_progress(
            vt,
            idx.min(8) + 1,
            0.035,
            0.52,
            IbmCurve::ExpressiveEntrance,
        );
        let (part_slide, part_fade) = part_curve(ss, idx.min(5));
        let rk = rk_in * part_fade;
        let part_dx = if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
        let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), list_w, row_h);
        let selected = idx == app.selected_module;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SelectModule(idx));
        if rk > 0.01 && is_visible(row, clip) {
            let row_bg = if pressed {
                pal.layer_hover
            } else if selected {
                pal.layer_selected
            } else {
                card_bg
            };
            dl.fill_rect(row, alpha_scale(row_bg, rk));
            dl.fill_rect(
                Rect::new(
                    row.x,
                    row.y + row.h - (1.0 * dp).max(1.0),
                    row.w,
                    (1.0 * dp).max(1.0),
                ),
                alpha_scale(pal.border_subtle, rk),
            );

            let tag_lbl = if module.enabled { s.active } else { s.disabled };
            let (tbg, tfg) = if module.enabled {
                (pal.tag_green_bg, pal.tag_green_fg)
            } else {
                (pal.tag_gray_bg, pal.tag_gray_fg)
            };
            let tag_w = (72.0 * dp).round();
            let tag_h = (22.0 * dp).round();
            let tag_rect = Rect::new(
                row.x + row.w - tag_w - 14.0 * dp,
                row.y + 14.0 * dp,
                tag_w,
                tag_h,
            );
            draw_carbon_tag(
                dl,
                tag_rect,
                tag_lbl,
                alpha_scale(tbg, rk),
                alpha_scale(tfg, rk),
                dp,
            );

            let left_edge = if module.legacy_script {
                let (wbg, wfg) = badge_colors(BadgeTone::Warning, pal);
                let lb = s.legacy_script_badge;
                let lw =
                    measure_text(lb, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 14.0 * dp;
                let l_rect = Rect::new(tag_rect.x - lw - 6.0 * dp, tag_rect.y, lw, tag_h);
                draw_carbon_tag(
                    dl,
                    l_rect,
                    lb,
                    alpha_scale(wbg, rk),
                    alpha_scale(wfg, rk),
                    dp,
                );
                l_rect.x
            } else {
                tag_rect.x
            };
            let text_w = (left_edge - row.x - 26.0 * dp).max(80.0);
            let name_fit = truncate_to_width(
                &module.name,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                text_w,
            );
            dl.draw_text(
                &name_fit,
                row.x + 16.0 * dp,
                row.y + 14.0 * dp,
                FontFace::PlexSansMedium,
                (14.5 * dp).round(),
                alpha_scale(pal.text_primary, rk),
            );
            let meta = if let Some(ref scope) = module.vfs_scope {
                format!("{} · {} · {}", module.version, module.author, scope)
            } else {
                format!("{} · {}", module.version, module.author)
            };
            let meta_fit = truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                text_w,
            );
            dl.draw_text(
                &meta_fit,
                row.x + 16.0 * dp,
                row.y + 40.0 * dp,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_secondary, rk),
            );
            hits.push((clip_rect(row, clip), UiAction::SelectModule(idx)));
        }
        y += row_h;
    }

    let (ind_slide, ind_fade) = part_curve(ss, 1);
    let ind_y = start_y + app.module_indicator.value() * row_h;
    let ind_rect = Rect::new(
        x0 - ind_slide * (vp.w * 0.8 + 48.0 * dp),
        ind_y,
        (3.0 * dp).round(),
        row_h,
    );
    if is_visible(ind_rect, clip) && ind_fade > 0.02 {
        dl.fill_rect(ind_rect, alpha_scale(pal.interactive, ind_fade));
    }

    let sel_idx = app.selected_module.min(app.telemetry.modules.len() - 1);
    let mod_ref = &app.telemetry.modules[sel_idx];
    let (pan_slide, pan_fade) = part_curve(ss, 3);
    let ik = app.inspector_transition.value() * pan_fade;
    let (dx, dy, dw) = if m.split_detail {
        (
            detail_x + pan_slide * (vp.w * 0.78 + 48.0 * dp),
            start_y + (1.0 - app.inspector_transition.value()) * (10.0 * dp),
            detail_w,
        )
    } else {
        (x0, y + 16.0 * dp + pan_slide * (180.0 * dp), cw)
    };
    let panel_h = (224.0 * dp).round();
    let panel = Rect::new(dx, dy, dw, panel_h);
    if pan_fade > 0.01 && is_visible(panel, clip) {
        dl.fill_rect(panel, alpha_scale(card_bg, pan_fade));
        dl.fill_rect(
            Rect::new(panel.x, panel.y, panel.w * ik, (2.0 * dp).max(1.0)),
            alpha_scale(pal.interactive, pan_fade),
        );

        let ip = 16.0 * dp;
        dl.draw_text(
            "MODULE INSPECTOR",
            panel.x + ip,
            panel.y + 14.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_helper, ik),
        );
        dl.draw_text(
            &truncate_to_width(
                &mod_ref.name,
                FontFace::PlexSansLight,
                (20.0 * dp).round(),
                dw - ip * 2.0,
            ),
            panel.x + ip,
            panel.y + 34.0 * dp,
            FontFace::PlexSansLight,
            (20.0 * dp).round(),
            alpha_scale(pal.text_primary, ik),
        );
        let id_line = format!("ID: {}  |  VERSION: {}", mod_ref.id, mod_ref.version);
        dl.draw_text(
            &truncate_to_width(
                &id_line,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                dw - ip * 2.0,
            ),
            panel.x + ip,
            panel.y + 66.0 * dp,
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            alpha_scale(pal.link_primary, ik),
        );
        draw_text_wrapped_dl(
            dl,
            &mod_ref.description,
            panel.x + ip,
            panel.y + 92.0 * dp,
            dw - ip * 2.0,
            FontFace::PlexSansRegular,
            (13.0 * dp).round(),
            alpha_scale(pal.text_secondary, ik),
            Some(3),
        );

        let btn = Rect::new(
            panel.x + ip,
            panel.y + panel.h - (58.0 * dp).round(),
            (dw - ip * 2.0).min(260.0 * dp),
            (44.0 * dp).round(),
        );
        draw_carbon_button(
            dl,
            app,
            btn,
            s.toggle_module,
            if mod_ref.enabled {
                CarbonIcon::Checkmark
            } else {
                CarbonIcon::Warning
            },
            if mod_ref.enabled {
                pal.button_secondary
            } else {
                pal.interactive
            },
            pal.interactive_hover,
            pal.text_on_color,
            dp,
            clip,
            hits,
            UiAction::ToggleModule(sel_idx),
        );
    }

    let bottom = if m.split_detail {
        y.max(dy + panel_h)
    } else {
        dy + panel_h
    };
    let mut my = bottom + 14.0 * dp;
    let ittk_h = (104.0 * dp).round();
    let ittk_rect = Rect::new(vp.x + pad, my, (vp.w - pad * 2.0).max(160.0), ittk_h);
    if ss_alpha > 0.01 && is_visible(ittk_rect, clip) {
        dl.fill_rect(ittk_rect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(ittk_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(ittk_rect.x, ittk_rect.y, (3.0 * dp).round(), ittk_rect.h),
            alpha_scale(pal.support_success, ss_alpha),
        );
        dl.draw_text(
            "ITTK Automations — Declarative TOML Engine",
            ittk_rect.x + 14.0 * dp,
            ittk_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let alines = [
            "Rules   : usb_c_display, charger, battery_level, wifi_ssid",
            "Sandbox : Cycle-guarded (depth 4), zero arbitrary shell exec",
            "CLI     : aura automation validate <file.toml> | demo",
        ];
        let mut aly = ittk_rect.y + 38.0 * dp;
        for line in alines {
            dl.draw_text(
                &truncate_to_width(
                    line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    ittk_rect.w - 28.0 * dp,
                ),
                ittk_rect.x + 14.0 * dp,
                aly,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            aly += 18.0 * dp;
        }
    }
    my += ittk_h + 24.0 * dp;
    (my + scroll_y) - vp.y
}

fn render_rescue(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if let Some(session) = &app.installer {
        return render_installer_wizard(dl, app, session, pal, scroll_y, clip, ss, hits);
    }

    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let ss_alpha = (1.0 - ss * 0.92).clamp(0.0, 1.0);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::Rescue,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "AURA UNIVERSAL INSTALLER",
        s.rescue_title,
        s.rescue_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);

    let (g_slide, g_fade) = part_curve(ss, 0);
    let guard_msg = format!(
        "A/B Slot Guard active — booted on slot {} ({}) with Pre-Flight, Zip-Slip & SHA-256 verification.",
        app.telemetry.active_slot, app.telemetry.root_provider
    );
    if g_fade > 0.01 {
        y = draw_inline_notice(
            dl,
            x0 - g_slide * (vp.w * 0.75 + 48.0 * dp),
            y,
            cw,
            &guard_msg,
            alpha_scale(pal.support_success, g_fade),
            pal,
            alpha_scale(card_bg, g_fade),
            dp,
            clip,
        );
    } else {
        y += (52.0 * dp).round();
    }
    y += 18.0 * dp;

    // ── Section 1: AURA Online Hub (Ecosystem Registry — top, collapsed by default) ─
    let acc_h = (48.0 * dp).round();
    let hub_hdr = Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h);
    let hub_item_count = app.hub_projects.len() + usize::from(app.dios_hub_offer.is_some());
    y = draw_installer_accordion_header(
        dl,
        app,
        hub_hdr,
        s.installer_hub_section,
        hub_item_count,
        app.installer_hub_expanded,
        InstallerSection::OnlineHub,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );
    // Overlay SYNC HUB button & ONLINE/CACHED tag cleanly to the left of the accordion chevron
    if g_fade > 0.01 && is_visible(hub_hdr, clip) {
        let chev_reserve = (40.0 * dp).round();
        let sync_w = (82.0 * dp).round();
        let sync_h = (26.0 * dp).round();
        let sync_btn = Rect::new(
            hub_hdr.x + hub_hdr.w - chev_reserve - sync_w,
            hub_hdr.y + ((hub_hdr.h - sync_h) * 0.5).round(),
            sync_w,
            sync_h,
        );
        let sync_pressed = app.pressed_action.as_ref() == Some(&UiAction::RefreshOnlineHub);
        dl.fill_rect(
            sync_btn,
            alpha_scale(
                if sync_pressed {
                    pal.interactive_hover
                } else {
                    pal.interactive
                },
                g_fade,
            ),
        );
        let sync_lbl = "SYNC HUB";
        let sw = measure_text(sync_lbl, FontFace::PlexMonoRegular, (10.5 * dp).round());
        dl.draw_text(
            sync_lbl,
            sync_btn.x + ((sync_btn.w - sw) * 0.5).round(),
            sync_btn.y + (7.0 * dp).round(),
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_on_color, g_fade),
        );
        hits.push((clip_rect(sync_btn, clip), UiAction::RefreshOnlineHub));

        let badge_w = (60.0 * dp).round();
        let badge_h = (22.0 * dp).round();
        if cw >= 380.0 * dp {
            draw_carbon_tag(
                dl,
                Rect::new(
                    sync_btn.x - badge_w - (8.0 * dp).round(),
                    hub_hdr.y + ((hub_hdr.h - badge_h) * 0.5).round(),
                    badge_w,
                    badge_h,
                ),
                if app.hub_synced_online {
                    "ONLINE"
                } else {
                    "CACHED"
                },
                alpha_scale(
                    if app.hub_synced_online {
                        pal.support_success
                    } else {
                        pal.layer_02
                    },
                    g_fade,
                ),
                alpha_scale(
                    if app.hub_synced_online {
                        pal.text_on_color
                    } else {
                        pal.text_secondary
                    },
                    g_fade,
                ),
                dp,
            );
        }
    }

    if app.installer_hub_expanded {
        if let Some(ref offer) = app.dios_hub_offer {
            let dios_h = (92.0 * dp).round();
            let card = Rect::new(x0, y, cw, dios_h);
            let dios_badge = app
                .capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                .badge();
            let dios_disabled = dios_badge.is_some();
            if g_fade > 0.01 && is_visible(card, clip) {
                dl.fill_rect(
                    card,
                    alpha_scale(
                        if dios_disabled {
                            pal.surface_disabled
                        } else {
                            card_bg
                        },
                        g_fade,
                    ),
                );
                dl.fill_rect(
                    Rect::new(card.x, card.y, (3.0 * dp).max(2.0), card.h),
                    alpha_scale(
                        if dios_disabled {
                            pal.text_disabled
                        } else {
                            pal.interactive
                        },
                        g_fade,
                    ),
                );
                dl.fill_rect(
                    Rect::new(
                        card.x,
                        card.y + card.h - (1.0 * dp).max(1.0),
                        card.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(pal.border_subtle, g_fade),
                );

                let btn_w = if dios_disabled {
                    (88.0 * dp).round()
                } else {
                    (92.0 * dp).round()
                };
                let btn_h = (32.0 * dp).round();
                let btn = Rect::new(
                    card.x + card.w - btn_w - 12.0 * dp,
                    card.y + ((card.h - btn_h) * 0.5).round(),
                    btn_w,
                    btn_h,
                );
                let text_w = (btn.x - card.x - 24.0 * dp).max(80.0);

                let title = if app.language == Language::De {
                    format!("DIOS für {} verfügbar", offer.device_name)
                } else {
                    format!("DIOS available for {}", offer.device_name)
                };
                let meta = format!(
                    "{} · {} MB · {}",
                    offer.version, offer.total_size_mb, offer.device_key
                );
                let sub = if app.language == Language::De {
                    format!(
                        "{} · {} Chunks · Dynamische GApps",
                        offer.soc_platform, offer.chunk_count
                    )
                } else {
                    format!(
                        "{} · {} chunks · Dynamic GApps",
                        offer.soc_platform, offer.chunk_count
                    )
                };

                dl.draw_text(
                    &truncate_to_width(
                        &title,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        text_w,
                    ),
                    card.x + 16.0 * dp,
                    card.y + 16.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(
                        if dios_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_primary
                        },
                        g_fade,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &meta,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        text_w,
                    ),
                    card.x + 16.0 * dp,
                    card.y + 42.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_secondary, g_fade),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &sub,
                        FontFace::PlexSansRegular,
                        (10.5 * dp).round(),
                        text_w,
                    ),
                    card.x + 16.0 * dp,
                    card.y + 62.0 * dp,
                    FontFace::PlexSansRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_secondary, g_fade),
                );

                if let Some(badge) = dios_badge {
                    draw_carbon_tag(
                        dl,
                        btn,
                        badge.label(),
                        alpha_scale(pal.layer_02, g_fade),
                        alpha_scale(pal.text_disabled, g_fade),
                        dp,
                    );
                } else {
                    let pressed =
                        app.pressed_action.as_ref() == Some(&UiAction::LaunchDiosHubInstall);
                    dl.fill_rect(
                        btn,
                        alpha_scale(
                            if pressed {
                                pal.interactive_hover
                            } else {
                                pal.interactive
                            },
                            g_fade,
                        ),
                    );
                    let cta = if app.language == Language::De {
                        "Installieren"
                    } else {
                        "Install"
                    };
                    let cw_txt = measure_text(cta, FontFace::PlexSansMedium, (12.0 * dp).round());
                    dl.draw_text(
                        cta,
                        btn.x + ((btn.w - cw_txt) * 0.5).round(),
                        btn.y + (9.0 * dp).round(),
                        FontFace::PlexSansMedium,
                        (12.0 * dp).round(),
                        alpha_scale(pal.text_on_color, g_fade),
                    );
                    hits.push((clip_rect(btn, clip), UiAction::LaunchDiosHubInstall));
                }
            }
            y += dios_h + 6.0 * dp;
        }
        if app.hub_projects.is_empty() && app.dios_hub_offer.is_none() {
            let empty_h = (64.0 * dp).round();
            let empty_r = Rect::new(x0, y, cw, empty_h);
            if g_fade > 0.01 && is_visible(empty_r, clip) {
                dl.fill_rect(empty_r, alpha_scale(card_bg, g_fade));
                dl.fill_rect(
                    Rect::new(empty_r.x, empty_r.y, (3.0 * dp).max(2.0), empty_r.h),
                    alpha_scale(pal.border_strong, g_fade),
                );
                let title = if app.language == Language::De {
                    "Noch keine Community-Pakete registriert"
                } else {
                    "No community packages registered yet"
                };
                let body = if app.language == Language::De {
                    "AURA aktualisiert sich über den eingebauten Self-Updater. Nutze unten den Starter-Katalog oder DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ACTION@main."
                } else {
                    "AURA updates via its built-in Self-Updater. Browse the Starter Catalog below or publish modules via DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ACTION@main."
                };
                dl.draw_text(
                    &truncate_to_width(
                        title,
                        FontFace::PlexSansMedium,
                        (13.0 * dp).round(),
                        (empty_r.w - 32.0 * dp).max(80.0),
                    ),
                    empty_r.x + 16.0 * dp,
                    empty_r.y + 12.0 * dp,
                    FontFace::PlexSansMedium,
                    (13.0 * dp).round(),
                    alpha_scale(pal.text_primary, g_fade),
                );
                dl.draw_text(
                    &truncate_to_width(
                        body,
                        FontFace::PlexSansRegular,
                        (11.0 * dp).round(),
                        (empty_r.w - 32.0 * dp).max(80.0),
                    ),
                    empty_r.x + 16.0 * dp,
                    empty_r.y + 35.0 * dp,
                    FontFace::PlexSansRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.text_secondary, g_fade),
                );
            }
            y += empty_h + 6.0 * dp;
            if let Some(ref note) = app.dios_hub_status_note {
                let note_h = (42.0 * dp).round();
                let note_r = Rect::new(x0, y, cw, note_h);
                if g_fade > 0.01 && is_visible(note_r, clip) {
                    dl.fill_rect(note_r, alpha_scale(pal.layer_02, g_fade));
                    dl.fill_rect(
                        Rect::new(note_r.x, note_r.y, (3.0 * dp).max(2.0), note_r.h),
                        alpha_scale(pal.support_warning, g_fade),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            note,
                            FontFace::PlexMonoRegular,
                            (10.5 * dp).round(),
                            (note_r.w - 32.0 * dp).max(80.0),
                        ),
                        note_r.x + 16.0 * dp,
                        note_r.y + 14.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_secondary, g_fade),
                    );
                }
                y += note_h + 6.0 * dp;
            }
        }
        let hub_row_h = (82.0 * dp).round();
        for (idx, proj) in app.hub_projects.iter().enumerate() {
            let rk_in =
                stagger_progress(vt, idx.min(8) + 1, 0.04, 0.52, IbmCurve::ExpressiveEntrance);
            let (part_slide, part_fade) = part_curve(ss, idx.min(5) + 1);
            let rk = rk_in * part_fade;
            let part_dx =
                if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
            let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), cw, hub_row_h);
            let pressed = app.pressed_action.as_ref() == Some(&UiAction::InstallHubProject(idx));
            let tpl_lower = proj.template.to_ascii_lowercase();
            let is_flash_proj = tpl_lower.contains("rom")
                || tpl_lower.contains("kernel")
                || tpl_lower.contains("gsi");
            let proj_badge = if is_flash_proj {
                app.capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                    .badge()
            } else {
                None
            };
            let proj_disabled = proj_badge.is_some();
            if rk > 0.01 && is_visible(row, clip) {
                dl.fill_rect(
                    row,
                    alpha_scale(
                        if proj_disabled {
                            pal.surface_disabled
                        } else if pressed {
                            pal.layer_hover
                        } else {
                            card_bg
                        },
                        rk,
                    ),
                );
                dl.fill_rect(
                    Rect::new(row.x, row.y, (3.0 * dp).max(2.0), row.h),
                    alpha_scale(
                        if proj_disabled {
                            pal.text_disabled
                        } else {
                            pal.interactive
                        },
                        rk,
                    ),
                );
                dl.fill_rect(
                    Rect::new(
                        row.x,
                        row.y + row.h - (1.0 * dp).max(1.0),
                        row.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(
                        if proj_disabled {
                            pal.border_disabled
                        } else {
                            pal.border_subtle
                        },
                        rk,
                    ),
                );

                let tag_w = if proj_disabled {
                    (82.0 * dp).round()
                } else {
                    (72.0 * dp).round()
                };
                let tag_h = (22.0 * dp).round();
                let (tag_lbl, tbg, tfg) = if let Some(b) = proj_badge {
                    let (bg, fg) = capability_badge_colors(b, pal);
                    (b.label(), bg, fg)
                } else {
                    ("GET ZIP", pal.interactive, pal.text_on_color)
                };
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        row.x + row.w - tag_w - 14.0 * dp,
                        row.y + 12.0 * dp,
                        tag_w,
                        tag_h,
                    ),
                    tag_lbl,
                    alpha_scale(tbg, rk),
                    alpha_scale(tfg, rk),
                    dp,
                );

                let meta_right = format!("{} · {} MB", proj.tag, proj.size_mb);
                let mr_w =
                    measure_text(&meta_right, FontFace::PlexMonoRegular, (10.5 * dp).round());
                dl.draw_text(
                    &meta_right,
                    row.x + row.w - mr_w - 14.0 * dp,
                    row.y + 42.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(
                        if proj_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_secondary
                        },
                        rk,
                    ),
                );

                let title_w = (row.w - tag_w - 42.0 * dp).max(80.0);
                let title_line = format!("{}  [{}]", proj.name, proj.template.to_uppercase());
                dl.draw_text(
                    &truncate_to_width(
                        &title_line,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        title_w,
                    ),
                    row.x + 16.0 * dp,
                    row.y + 11.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(
                        if proj_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_primary
                        },
                        rk,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &proj.repo,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        title_w,
                    ),
                    row.x + 16.0 * dp,
                    row.y + 34.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(
                        if proj_disabled {
                            pal.text_disabled
                        } else {
                            pal.link_primary
                        },
                        rk,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &proj.description,
                        FontFace::PlexSansRegular,
                        (11.5 * dp).round(),
                        (row.w - 32.0 * dp).max(80.0),
                    ),
                    row.x + 16.0 * dp,
                    row.y + 56.0 * dp,
                    FontFace::PlexSansRegular,
                    (11.5 * dp).round(),
                    alpha_scale(
                        if proj_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_helper
                        },
                        rk,
                    ),
                );
                if proj_disabled {
                    hits.push((
                        clip_rect(row, clip),
                        UiAction::DisabledCapabilityTap {
                            capability: CapabilityId::CustomRomKernelGsiInstall,
                            control_label: proj.name.clone(),
                        },
                    ));
                } else {
                    hits.push((clip_rect(row, clip), UiAction::InstallHubProject(idx)));
                }
            }
            y += hub_row_h;
        }

        // Curated Starter Catalog (Templates, ITTK Automations & Linux Profiles)
        if !app.starter_catalog.is_empty() {
            let hdr_r = Rect::new(x0, y + 6.0 * dp, cw, (24.0 * dp).round());
            if g_fade > 0.01 && is_visible(hdr_r, clip) {
                dl.draw_text(
                    "CURATED STARTER CATALOG · TEMPLATES, ITTK & LINUX",
                    hdr_r.x + 2.0 * dp,
                    hdr_r.y + 4.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_helper, g_fade),
                );
            }
            y += (30.0 * dp).round();
            let st_row_h = (58.0 * dp).round();
            for st in &app.starter_catalog {
                let row = Rect::new(x0, y, cw, st_row_h);
                if g_fade > 0.01 && is_visible(row, clip) {
                    dl.fill_rect(row, alpha_scale(card_bg, g_fade));
                    dl.fill_rect(
                        Rect::new(row.x, row.y, (3.0 * dp).max(2.0), row.h),
                        alpha_scale(pal.support_success, g_fade),
                    );
                    dl.fill_rect(
                        Rect::new(
                            row.x,
                            row.y + row.h - (1.0 * dp).max(1.0),
                            row.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, g_fade),
                    );
                    let badge = st.kind.to_uppercase();
                    let bw = (measure_text(&badge, FontFace::PlexMonoRegular, (9.5 * dp).round())
                        + 14.0 * dp)
                        .round();
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            row.x + row.w - bw - 12.0 * dp,
                            row.y + 10.0 * dp,
                            bw,
                            (20.0 * dp).round(),
                        ),
                        &badge,
                        alpha_scale(pal.layer_02, g_fade),
                        alpha_scale(pal.text_primary, g_fade),
                        dp,
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &st.name,
                            FontFace::PlexSansMedium,
                            (13.0 * dp).round(),
                            (row.w - bw - 40.0 * dp).max(80.0),
                        ),
                        row.x + 14.0 * dp,
                        row.y + 10.0 * dp,
                        FontFace::PlexSansMedium,
                        (13.0 * dp).round(),
                        alpha_scale(pal.text_primary, g_fade),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &st.summary,
                            FontFace::PlexSansRegular,
                            (11.0 * dp).round(),
                            (row.w - 28.0 * dp).max(80.0),
                        ),
                        row.x + 14.0 * dp,
                        row.y + 32.0 * dp,
                        FontFace::PlexSansRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_helper, g_fade),
                    );
                }
                y += st_row_h;
            }
        }
    }

    // ── Section 2: Local Flashable ZIP Packages (`/sdcard/Download`, expanded by default) ─
    y += (14.0 * dp).round();
    y = draw_installer_accordion_header(
        dl,
        app,
        Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h),
        s.installer_local_section,
        app.telemetry.downloads.len(),
        app.installer_local_expanded,
        InstallerSection::LocalPackages,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );

    if app.installer_local_expanded {
        if app.telemetry.downloads.is_empty() {
            if g_fade > 0.01 {
                y = draw_inline_notice(
                    dl,
                    x0 + g_slide * (vp.w * 0.75 + 48.0 * dp),
                    y,
                    cw,
                    s.no_downloads,
                    alpha_scale(pal.support_warning, g_fade),
                    pal,
                    alpha_scale(card_bg, g_fade),
                    dp,
                    clip,
                );
            }
        } else {
            let row_h = (68.0 * dp).round();
            for (idx, item) in app.telemetry.downloads.iter().enumerate() {
                let rk_in =
                    stagger_progress(vt, idx.min(8) + 2, 0.04, 0.52, IbmCurve::ExpressiveEntrance);
                let (part_slide, part_fade) = part_curve(ss, idx.min(5) + 2);
                let rk = rk_in * part_fade;
                let part_dx =
                    if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
                let row = Rect::new(x0 + part_dx, y + (1.0 - rk_in) * (12.0 * dp), cw, row_h);
                let pressed = app.pressed_action.as_ref() == Some(&UiAction::OpenZipPackage(idx));
                if rk > 0.01 && is_visible(row, clip) {
                    dl.fill_rect(
                        row,
                        alpha_scale(if pressed { pal.layer_hover } else { card_bg }, rk),
                    );
                    dl.fill_rect(
                        Rect::new(
                            row.x,
                            row.y + row.h - (1.0 * dp).max(1.0),
                            row.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, rk),
                    );
                    let isz = (18.0 * dp).round();
                    draw_icon(
                        dl,
                        CarbonIcon::Install,
                        row.x + 14.0 * dp,
                        row.y + ((row.h - isz) * 0.5).round(),
                        isz,
                        alpha_scale(pal.link_primary, rk),
                    );

                    let tag_w = (68.0 * dp).round();
                    let tag_h = (22.0 * dp).round();
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            row.x + row.w - tag_w - 14.0 * dp,
                            row.y + 12.0 * dp,
                            tag_w,
                            tag_h,
                        ),
                        "INSTALL",
                        alpha_scale(pal.interactive, rk),
                        alpha_scale(pal.text_on_color, rk),
                        dp,
                    );

                    let mb = item.size_bytes as f64 / 1_048_576.0;
                    let size_str = if mb >= 0.1 {
                        format!("{mb:.2} MB")
                    } else {
                        format!("{} KB", (item.size_bytes / 1024).max(1))
                    };
                    let sz_w =
                        measure_text(&size_str, FontFace::PlexMonoRegular, (11.0 * dp).round());
                    dl.draw_text(
                        &size_str,
                        row.x + row.w - sz_w - 14.0 * dp,
                        row.y + 42.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_secondary, rk),
                    );

                    let name_w = (row.w - tag_w - 72.0 * dp).max(80.0);
                    dl.draw_text(
                        &truncate_to_width(
                            &item.name,
                            FontFace::PlexSansMedium,
                            (14.0 * dp).round(),
                            name_w,
                        ),
                        row.x + 44.0 * dp,
                        row.y + 13.0 * dp,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        alpha_scale(pal.text_primary, rk),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &item.path,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            name_w,
                        ),
                        row.x + 44.0 * dp,
                        row.y + 39.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_helper, rk),
                    );
                    hits.push((clip_rect(row, clip), UiAction::OpenZipPackage(idx)));
                }
                y += row_h;
            }
        }
    }

    // ── Section 3: Built-in Interactive Package Templates (bottom, collapsible) ─
    let templates: [(PackageKind, &str, &str, Rgba); 3] = [
        (
            PackageKind::SystemlessModule,
            "Systemless Module Template",
            "Magisk / KernelSU / APatch · system.prop & interactive wizard",
            pal.interactive,
        ),
        (
            PackageKind::SystemMod,
            "System Mod Pack Template",
            "Selective audio/UI tweaks with checkboxes & radio profiles",
            ibm::CYAN_40,
        ),
        (
            PackageKind::CustomRom,
            "Custom ROM / OTA Template",
            "A/B inactive slot guard, GApps tier & clean-flash options",
            ibm::TEAL_40,
        ),
    ];

    y += (14.0 * dp).round();
    y = draw_installer_accordion_header(
        dl,
        app,
        Rect::new(x0 + g_slide * (vp.w * 0.65), y, cw, acc_h),
        s.installer_templates_section,
        templates.len(),
        app.installer_templates_expanded,
        InstallerSection::Templates,
        pal,
        card_bg,
        g_fade,
        dp,
        clip,
        hits,
    );

    if app.installer_templates_expanded {
        let gap = (4.0 * dp).round();
        let tpl_cols = if cw >= 620.0 * dp { 3 } else { 1 };
        let tpl_w = (cw - gap * (tpl_cols as f32 - 1.0)) / tpl_cols as f32;
        let tpl_h = (82.0 * dp).round();
        for (idx, (kind, title, desc, accent)) in templates.iter().enumerate() {
            let rk_in = stagger_progress(vt, idx + 5, 0.04, 0.50, IbmCurve::ExpressiveEntrance);
            let (part_slide, part_fade) = part_curve(ss, idx + 3);
            let rk = rk_in * part_fade;
            let col = idx % tpl_cols;
            let row_i = idx / tpl_cols;
            let part_dx =
                if idx % 2 == 0 { -1.0 } else { 1.0 } * part_slide * (vp.w * 0.8 + 48.0 * dp);
            let rect = Rect::new(
                x0 + col as f32 * (tpl_w + gap) + part_dx,
                y + row_i as f32 * (tpl_h + gap) + (1.0 - rk_in) * (12.0 * dp),
                tpl_w,
                tpl_h,
            );
            let pressed = app.pressed_action.as_ref() == Some(&UiAction::OpenTemplate(*kind));
            let tpl_badge = if *kind == PackageKind::CustomRom {
                app.capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                    .badge()
            } else {
                None
            };
            let tpl_disabled = tpl_badge.is_some();
            if rk > 0.01 && is_visible(rect, clip) {
                dl.fill_rect(
                    rect,
                    alpha_scale(
                        if tpl_disabled {
                            pal.surface_disabled
                        } else if pressed {
                            pal.layer_hover
                        } else {
                            card_bg
                        },
                        rk,
                    ),
                );
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                    alpha_scale(
                        if tpl_disabled {
                            pal.text_disabled
                        } else {
                            *accent
                        },
                        rk,
                    ),
                );
                dl.fill_rect(
                    Rect::new(
                        rect.x,
                        rect.y + rect.h - (1.0 * dp).max(1.0),
                        rect.w,
                        (1.0 * dp).max(1.0),
                    ),
                    alpha_scale(
                        if tpl_disabled {
                            pal.border_disabled
                        } else {
                            pal.border_subtle
                        },
                        rk,
                    ),
                );

                let badge_w = if tpl_disabled {
                    (84.0 * dp).round()
                } else {
                    (76.0 * dp).round()
                };
                let badge_h = (22.0 * dp).round();
                let (blbl, bbg, bfg) = if let Some(b) = tpl_badge {
                    let (bg, fg) = capability_badge_colors(b, pal);
                    (b.label(), bg, fg)
                } else {
                    (kind.badge(), pal.tag_blue_bg, pal.tag_blue_fg)
                };
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rect.x + rect.w - badge_w - 14.0 * dp,
                        rect.y + 14.0 * dp,
                        badge_w,
                        badge_h,
                    ),
                    blbl,
                    alpha_scale(bbg, rk),
                    alpha_scale(bfg, rk),
                    dp,
                );

                let text_w = (rect.w - badge_w - 40.0 * dp).max(80.0);
                dl.draw_text(
                    &truncate_to_width(
                        title,
                        FontFace::PlexSansMedium,
                        (14.5 * dp).round(),
                        text_w,
                    ),
                    rect.x + 16.0 * dp,
                    rect.y + 14.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.5 * dp).round(),
                    alpha_scale(
                        if tpl_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_primary
                        },
                        rk,
                    ),
                );
                dl.draw_text(
                    &truncate_to_width(
                        desc,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        rect.w - 48.0 * dp,
                    ),
                    rect.x + 16.0 * dp,
                    rect.y + 42.0 * dp,
                    FontFace::PlexSansRegular,
                    (12.0 * dp).round(),
                    alpha_scale(
                        if tpl_disabled {
                            pal.text_disabled
                        } else {
                            pal.text_secondary
                        },
                        rk,
                    ),
                );
                let isz = (16.0 * dp).round();
                draw_icon(
                    dl,
                    if tpl_disabled {
                        CarbonIcon::Shield
                    } else {
                        CarbonIcon::ArrowRight
                    },
                    rect.x + rect.w - isz - 14.0 * dp,
                    rect.y + rect.h - isz - 12.0 * dp,
                    isz,
                    alpha_scale(
                        if tpl_disabled {
                            pal.text_disabled
                        } else {
                            pal.link_primary
                        },
                        rk,
                    ),
                );
                if tpl_disabled {
                    hits.push((
                        clip_rect(rect, clip),
                        UiAction::DisabledCapabilityTap {
                            capability: CapabilityId::CustomRomKernelGsiInstall,
                            control_label: (*title).to_string(),
                        },
                    ));
                } else {
                    hits.push((clip_rect(rect, clip), UiAction::OpenTemplate(*kind)));
                }
            }
        }
        y += templates.len().div_ceil(tpl_cols) as f32 * (tpl_h + gap);
    }

    (y + 24.0 * dp + scroll_y) - vp.y
}

/// IBM Carbon Accordion section header bar (expand/collapse with subtle active bar, count pill, and chevron).
#[allow(clippy::too_many_arguments)]
fn draw_installer_accordion_header(
    dl: &mut DisplayList,
    app: &AuraApp,
    rect: Rect,
    title: &str,
    count: usize,
    expanded: bool,
    section: InstallerSection,
    pal: Palette,
    card_bg: Rgba,
    alpha: f32,
    dp: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    if alpha > 0.01 && is_visible(rect, clip) {
        let action = UiAction::ToggleInstallerSection(section);
        let pressed = app.pressed_action.as_ref() == Some(&action);
        let bg = if pressed {
            pal.layer_hover
        } else if expanded {
            pal.layer_02.with_alpha(card_bg.a)
        } else {
            card_bg
        };
        dl.fill_rect(rect, alpha_scale(bg, alpha));
        let rule = (1.0 * dp).max(1.0);
        dl.fill_rect(
            Rect::new(rect.x, rect.y, rect.w, rule),
            alpha_scale(pal.border_subtle, alpha),
        );
        dl.fill_rect(
            Rect::new(rect.x, rect.y + rect.h - rule, rect.w, rule),
            alpha_scale(pal.border_subtle, alpha),
        );
        if expanded {
            dl.fill_rect(
                Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                alpha_scale(pal.interactive, alpha),
            );
        }

        let isz = (16.0 * dp).round();
        let chev_x = rect.x + rect.w - isz - (14.0 * dp).round();
        let chev_y = rect.y + ((rect.h - isz) * 0.5).round();
        draw_icon(
            dl,
            if expanded {
                CarbonIcon::ChevronUp
            } else {
                CarbonIcon::ChevronDown
            },
            chev_x,
            chev_y,
            isz,
            alpha_scale(
                if expanded {
                    pal.text_primary
                } else {
                    pal.text_secondary
                },
                alpha,
            ),
        );

        let count_str = count.to_string();
        let count_w = (measure_text(&count_str, FontFace::PlexMonoRegular, (10.5 * dp).round())
            + 12.0 * dp)
            .max(24.0 * dp)
            .round();
        let count_h = (20.0 * dp).round();

        let reserve_right = if section == InstallerSection::OnlineHub {
            (204.0 * dp).round()
        } else {
            (46.0 * dp).round()
        };
        let title_max_w = (rect.w - reserve_right - count_w - 28.0 * dp).max(80.0);
        let title_trunc = truncate_to_width(
            title,
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            title_max_w,
        );
        let title_w = measure_text(&title_trunc, FontFace::PlexMonoRegular, (11.5 * dp).round());
        let title_x = rect.x + (14.0 * dp).round();
        dl.draw_text(
            &title_trunc,
            title_x,
            rect.y + ((rect.h - 13.0 * dp) * 0.5).round(),
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            alpha_scale(
                if expanded {
                    pal.text_primary
                } else {
                    pal.text_secondary
                },
                alpha,
            ),
        );

        draw_carbon_tag(
            dl,
            Rect::new(
                title_x + title_w + (8.0 * dp).round(),
                rect.y + ((rect.h - count_h) * 0.5).round(),
                count_w,
                count_h,
            ),
            &count_str,
            alpha_scale(pal.layer_01, alpha),
            alpha_scale(pal.text_secondary, alpha),
            dp,
        );

        hits.push((clip_rect(rect, clip), action));
    }
    rect.y + rect.h
}

/// 4-Step Focused Kiosk Setup Wizard (`aura setup` / `ui_mode = "setup-wizard"`).
#[allow(clippy::too_many_arguments)]
fn render_setup_wizard(
    dl: &mut DisplayList,
    app: &AuraApp,
    setup: &crate::setup_wizard::SetupWizardState,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    use crate::setup_wizard::{SetupInstallMode, SetupPayloadSource, SetupRootChoice, SetupStep};

    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    if ss_alpha <= 0.01 {
        return 0.0;
    }
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);
    let s = app.strings();
    let lang = app.language;
    let gap = (8.0 * dp).round();

    // 1. IBM Carbon 4-Step Progress Indicator Bar
    let steps = ["1 PRE-FLIGHT", "2 MODE & ROOT", "3 REVIEW", "4 EXECUTE"];
    let cur_idx = setup.step.index();
    let seg_gap = (2.0 * dp).max(1.0);
    let seg_w = (cw - seg_gap * 3.0) / 4.0;
    let seg_h = (36.0 * dp).round();
    for (i, label) in steps.iter().enumerate() {
        let r = Rect::new(x0 + i as f32 * (seg_w + seg_gap), y, seg_w, seg_h);
        if is_visible(r, clip) {
            let done = i < cur_idx || (setup.completed && setup.succeeded);
            let active = i == cur_idx && !setup.completed;
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            let rail_col = if done {
                pal.support_success
            } else if active {
                pal.interactive
            } else {
                pal.border_subtle
            };
            dl.fill_rect(
                Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                alpha_scale(rail_col, ss_alpha),
            );
            let fit = truncate_to_width(
                label,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                r.w - 8.0 * dp,
            );
            let tw = measure_text(&fit, FontFace::PlexMonoRegular, (9.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - tw) * 0.5).max(4.0),
                r.y + 13.0 * dp,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if active || done {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
        }
    }
    y += seg_h + 14.0 * dp;

    match setup.step {
        SetupStep::Preflight => {
            // Card A: Device & Storage
            let card_h = (118.0 * dp).round();
            let rect = Rect::new(x0, y, cw, card_h);
            if is_visible(rect, clip) {
                dl.fill_rect(rect, alpha_scale(card_bg, ss_alpha));
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
                dl.draw_text(
                    "PRE-FLIGHT · DEVICE & STORAGE",
                    rect.x + 14.0 * dp,
                    rect.y + 12.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &format!("{} ({})", setup.device_model, setup.device_codename),
                        FontFace::PlexSansMedium,
                        (16.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    rect.y + 34.0 * dp,
                    FontFace::PlexSansMedium,
                    (16.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let free_gb = setup.free_storage_mb as f32 / 1024.0;
                let total_gb = setup.total_storage_mb as f32 / 1024.0;
                let line2 = format!(
                    "Slot {} · Storage {:.1} / {:.1} GB free",
                    setup.active_slot, free_gb, total_gb
                );
                dl.draw_text(
                    &truncate_to_width(
                        &line2,
                        FontFace::PlexMonoRegular,
                        (11.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    rect.y + 64.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                let root_line = format!("Root Backend: {}", setup.active_root_backend);
                dl.draw_text(
                    &truncate_to_width(
                        &root_line,
                        FontFace::PlexMonoRegular,
                        (11.5 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect.x + 14.0 * dp,
                    rect.y + 88.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
            }
            y += card_h + gap;

            // Card B: Bootloader Guard & Payload Source
            let card2_h = (112.0 * dp).round();
            let rect2 = Rect::new(x0, y, cw, card2_h);
            if is_visible(rect2, clip) {
                let locked = setup.is_write_locked();
                dl.fill_rect(rect2, alpha_scale(card_bg, ss_alpha));
                dl.fill_rect(
                    Rect::new(rect2.x, rect2.y, (3.0 * dp).round(), rect2.h),
                    alpha_scale(
                        if locked {
                            pal.support_warning
                        } else {
                            pal.support_success
                        },
                        ss_alpha,
                    ),
                );
                dl.draw_text(
                    "BOOTLOADER & PAYLOAD SOURCE",
                    rect2.x + 14.0 * dp,
                    rect2.y + 12.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                let bl_badge = if locked { "LOCKED BL" } else { "UNLOCKED BL" };
                let (bbg, bfg) = badge_colors(
                    if locked {
                        BadgeTone::Warning
                    } else {
                        BadgeTone::Success
                    },
                    pal,
                );
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rect2.x + 14.0 * dp,
                        rect2.y + 34.0 * dp,
                        112.0 * dp,
                        22.0 * dp,
                    ),
                    bl_badge,
                    alpha_scale(bbg, ss_alpha),
                    alpha_scale(bfg, ss_alpha),
                    dp,
                );
                let p_tone = match setup.payload_source {
                    SetupPayloadSource::BundledKmiPool { .. } => BadgeTone::Success,
                    SetupPayloadSource::OnlineKmiFallback => BadgeTone::Info,
                    SetupPayloadSource::OfflineNoPool => BadgeTone::Warning,
                };
                let (pbg, pfg) = badge_colors(p_tone, pal);
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rect2.x + 134.0 * dp,
                        rect2.y + 34.0 * dp,
                        134.0 * dp,
                        22.0 * dp,
                    ),
                    setup.payload_source.badge(),
                    alpha_scale(pbg, ss_alpha),
                    alpha_scale(pfg, ss_alpha),
                    dp,
                );
                let ps_summary = setup.payload_source.summary(lang);
                dl.draw_text(
                    &truncate_to_width(
                        &ps_summary,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        cw - 28.0 * dp,
                    ),
                    rect2.x + 14.0 * dp,
                    rect2.y + 72.0 * dp,
                    FontFace::PlexSansRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
            }
            y += card2_h + 18.0 * dp;

            // Navigation Row
            let btn_w = ((cw - gap) * 0.5).max(100.0);
            let btn_h = (46.0 * dp).round();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, btn_w, btn_h),
                s.exit_aura,
                CarbonIcon::Exit,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RequestExit,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + btn_w + gap, y, btn_w, btn_h),
                s.setup_next_btn,
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::SetupNext,
            );
            y += btn_h + 16.0 * dp;
        }
        SetupStep::Configure => {
            // 2a. Install Mode
            dl.draw_text(
                "INSTALLATION MODE",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;
            for (mode, lbl) in [
                (
                    SetupInstallMode::PermanentModuleFree,
                    s.setup_mode_permanent,
                ),
                (SetupInstallMode::LiveSessionOnly, s.setup_mode_live),
            ] {
                let active = setup.install_mode == mode;
                let r = Rect::new(x0, y, cw, (46.0 * dp).round());
                if is_visible(r, clip) {
                    dl.fill_rect(
                        r,
                        alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
                    );
                    let fit = truncate_to_width(
                        lbl,
                        FontFace::PlexSansMedium,
                        (13.0 * dp).round(),
                        cw - 28.0 * dp,
                    );
                    dl.draw_text(
                        &fit,
                        r.x + 14.0 * dp,
                        r.y + 14.0 * dp,
                        FontFace::PlexSansMedium,
                        (13.0 * dp).round(),
                        alpha_scale(
                            if active {
                                pal.text_on_color
                            } else {
                                pal.text_primary
                            },
                            ss_alpha,
                        ),
                    );
                    hits.push((clip_rect(r, clip), UiAction::SetupSetInstallMode(mode)));
                }
                y += (46.0 * dp).round() + 6.0 * dp;
            }
            y += 10.0 * dp;

            // 2b. Root Method Selection
            dl.draw_text(
                "ROOT METHOD (AURA-SU · ZERO-TOUCH)",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;
            for choice in SetupRootChoice::ALL {
                let active = setup.root_choice == choice;
                let allowed = setup.can_select_root(choice);
                let r = Rect::new(x0, y, cw, (42.0 * dp).round());
                if is_visible(r, clip) {
                    let bg = if active {
                        pal.interactive
                    } else if !allowed {
                        pal.surface_disabled
                    } else {
                        card_bg
                    };
                    dl.fill_rect(r, alpha_scale(bg, ss_alpha));
                    let fit = truncate_to_width(
                        choice.label(lang),
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        cw - 120.0 * dp,
                    );
                    dl.draw_text(
                        &fit,
                        r.x + 14.0 * dp,
                        r.y + 13.0 * dp,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        alpha_scale(
                            if active {
                                pal.text_on_color
                            } else if !allowed {
                                pal.text_disabled
                            } else {
                                pal.text_primary
                            },
                            ss_alpha,
                        ),
                    );
                    if !allowed {
                        let badge = if setup.is_write_locked() {
                            "LOCKED BL"
                        } else {
                            "OFFLINE"
                        };
                        let (tbg, tfg) = badge_colors(BadgeTone::Warning, pal);
                        draw_carbon_tag(
                            dl,
                            Rect::new(r.x + r.w - 98.0 * dp, r.y + 10.0 * dp, 86.0 * dp, 22.0 * dp),
                            badge,
                            alpha_scale(tbg, ss_alpha),
                            alpha_scale(tfg, ss_alpha),
                            dp,
                        );
                    }
                    hits.push((clip_rect(r, clip), UiAction::SetupSetRootChoice(choice)));
                }
                y += (42.0 * dp).round() + 4.0 * dp;
            }
            y += 12.0 * dp;

            // 2c. Stealth-Trigger Options (only for permanent module-free install)
            if setup.install_mode == SetupInstallMode::PermanentModuleFree {
                dl.draw_text(
                    "STEALTH-TRIGGER APK (PURE RUST · V2 SIGNED)",
                    x0,
                    y,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                y += 20.0 * dp;

                let label_row = format!("{}: {}", s.setup_stealth_label, setup.trigger_label());
                let rows: [(String, bool, bool, UiAction); 4] = [
                    (
                        s.setup_stealth_random_pkg.into(),
                        setup.randomize_package,
                        true,
                        UiAction::SetupToggleRandomPkg,
                    ),
                    (label_row, true, true, UiAction::SetupCycleTriggerLabel),
                    (
                        s.setup_stealth_self_heal.into(),
                        setup.self_heal,
                        true,
                        UiAction::SetupToggleSelfHeal,
                    ),
                    (
                        s.setup_stealth_system_app.into(),
                        setup.system_app,
                        !setup.is_write_locked(),
                        UiAction::SetupToggleSystemApp,
                    ),
                ];
                for (title, on, enabled, action) in rows {
                    let r = Rect::new(x0, y, cw, (44.0 * dp).round());
                    if is_visible(r, clip) {
                        dl.fill_rect(
                            r,
                            alpha_scale(
                                if !enabled {
                                    pal.surface_disabled
                                } else {
                                    card_bg
                                },
                                ss_alpha,
                            ),
                        );
                        let fit = truncate_to_width(
                            &title,
                            FontFace::PlexSansRegular,
                            (12.0 * dp).round(),
                            cw - 112.0 * dp,
                        );
                        dl.draw_text(
                            &fit,
                            r.x + 14.0 * dp,
                            r.y + 14.0 * dp,
                            FontFace::PlexSansRegular,
                            (12.0 * dp).round(),
                            alpha_scale(
                                if !enabled {
                                    pal.text_disabled
                                } else {
                                    pal.text_primary
                                },
                                ss_alpha,
                            ),
                        );
                        let (badge_txt, tone) = if !enabled {
                            ("LOCKED BL", BadgeTone::Warning)
                        } else if matches!(action, UiAction::SetupCycleTriggerLabel) {
                            ("CYCLE", BadgeTone::Info)
                        } else if on {
                            ("ON", BadgeTone::Success)
                        } else {
                            ("OFF", BadgeTone::Neutral)
                        };
                        let (tbg, tfg) = badge_colors(tone, pal);
                        draw_carbon_tag(
                            dl,
                            Rect::new(r.x + r.w - 94.0 * dp, r.y + 11.0 * dp, 82.0 * dp, 22.0 * dp),
                            badge_txt,
                            alpha_scale(tbg, ss_alpha),
                            alpha_scale(tfg, ss_alpha),
                            dp,
                        );
                        hits.push((clip_rect(r, clip), action));
                    }
                    y += (44.0 * dp).round() + 4.0 * dp;
                }
                y += 12.0 * dp;
            }

            let btn_w = ((cw - gap) * 0.5).max(100.0);
            let btn_h = (46.0 * dp).round();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, btn_w, btn_h),
                s.setup_back_btn,
                CarbonIcon::ArrowLeft,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::SetupBack,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + btn_w + gap, y, btn_w, btn_h),
                s.setup_next_btn,
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::SetupNext,
            );
            y += btn_h + 16.0 * dp;
        }
        SetupStep::Review => {
            let lines = setup.review_lines(lang);
            let box_h = (52.0 * dp + lines.len() as f32 * 28.0 * dp).round();
            let rect = Rect::new(x0, y, cw, box_h);
            if is_visible(rect, clip) {
                dl.fill_rect(rect, alpha_scale(card_bg, ss_alpha));
                dl.fill_rect(
                    Rect::new(rect.x, rect.y, (3.0 * dp).round(), rect.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
                dl.draw_text(
                    "REVIEW · PLANNED CHANGES",
                    rect.x + 14.0 * dp,
                    rect.y + 12.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                let mut ly = rect.y + 38.0 * dp;
                for line in &lines {
                    let fit = truncate_to_width(
                        line,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        cw - 28.0 * dp,
                    );
                    dl.draw_text(
                        &fit,
                        rect.x + 14.0 * dp,
                        ly,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    ly += 28.0 * dp;
                }
            }
            y += box_h + 18.0 * dp;

            let btn_w = ((cw - gap) * 0.5).max(100.0);
            let btn_h = (48.0 * dp).round();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, btn_w, btn_h),
                s.setup_back_btn,
                CarbonIcon::ArrowLeft,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::SetupBack,
            );
            let cta = if setup.install_mode == SetupInstallMode::LiveSessionOnly
                && setup.root_choice == SetupRootChoice::KeepCurrent
            {
                s.setup_launch_suite_btn
            } else {
                s.setup_start_btn
            };
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + btn_w + gap, y, btn_w, btn_h),
                cta,
                CarbonIcon::Shield,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::SetupExecute,
            );
            y += btn_h + 16.0 * dp;
        }
        SetupStep::Execute => {
            // Progress Bar Card
            let prog_h = (64.0 * dp).round();
            let prect = Rect::new(x0, y, cw, prog_h);
            if is_visible(prect, clip) {
                dl.fill_rect(prect, alpha_scale(card_bg, ss_alpha));
                let status_txt = if setup.running {
                    "EXECUTING SETUP & 4-GATE SELF-TEST..."
                } else if setup.succeeded {
                    "SETUP COMPLETE · ALL GATES PASSED"
                } else if setup.completed {
                    "SETUP FINISHED WITH ERRORS"
                } else {
                    "READY TO EXECUTE"
                };
                dl.draw_text(
                    status_txt,
                    prect.x + 14.0 * dp,
                    prect.y + 12.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(
                        if setup.completed && !setup.succeeded {
                            pal.support_error
                        } else if setup.succeeded {
                            pal.support_success
                        } else {
                            pal.text_primary
                        },
                        ss_alpha,
                    ),
                );
                let track = Rect::new(
                    prect.x + 14.0 * dp,
                    prect.y + 38.0 * dp,
                    cw - 28.0 * dp,
                    (8.0 * dp).round(),
                );
                dl.fill_rect(track, alpha_scale(pal.layer_02, ss_alpha));
                dl.fill_rect(
                    Rect::new(
                        track.x,
                        track.y,
                        (track.w * setup.progress.clamp(0.0, 1.0)).round(),
                        track.h,
                    ),
                    alpha_scale(
                        if setup.completed && !setup.succeeded {
                            pal.support_error
                        } else if setup.succeeded {
                            pal.support_success
                        } else {
                            pal.interactive
                        },
                        ss_alpha,
                    ),
                );
            }
            y += prog_h + gap;

            // 4-Gate Self-Test Cards
            for gate in &setup.gates {
                let gh = (52.0 * dp).round();
                let gr = Rect::new(x0, y, cw, gh);
                if is_visible(gr, clip) {
                    dl.fill_rect(gr, alpha_scale(card_bg, ss_alpha));
                    dl.fill_rect(
                        Rect::new(gr.x, gr.y, (3.0 * dp).round(), gr.h),
                        alpha_scale(
                            if gate.passed {
                                pal.support_success
                            } else {
                                pal.support_error
                            },
                            ss_alpha,
                        ),
                    );
                    dl.draw_text(
                        &format!("Gate {} · {}", gate.gate, gate.name),
                        gr.x + 14.0 * dp,
                        gr.y + 8.0 * dp,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &gate.detail,
                            FontFace::PlexMonoRegular,
                            (10.0 * dp).round(),
                            cw - 96.0 * dp,
                        ),
                        gr.x + 14.0 * dp,
                        gr.y + 30.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        alpha_scale(pal.text_secondary, ss_alpha),
                    );
                    let (tbg, tfg) = badge_colors(
                        if gate.passed {
                            BadgeTone::Success
                        } else {
                            BadgeTone::Danger
                        },
                        pal,
                    );
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            gr.x + gr.w - 72.0 * dp,
                            gr.y + 14.0 * dp,
                            60.0 * dp,
                            22.0 * dp,
                        ),
                        if gate.passed { "PASS" } else { "FAIL" },
                        alpha_scale(tbg, ss_alpha),
                        alpha_scale(tfg, ss_alpha),
                        dp,
                    );
                }
                y += gh + 4.0 * dp;
            }

            // Provisioned Stealth-Trigger Summary
            if let (Some(pkg), Some(sock)) = (&setup.provisioned_package, &setup.provisioned_socket)
            {
                let th = (54.0 * dp).round();
                let tr = Rect::new(x0, y, cw, th);
                if is_visible(tr, clip) {
                    dl.fill_rect(tr, alpha_scale(card_bg, ss_alpha));
                    dl.draw_text(
                        &truncate_to_width(
                            &format!("Stealth Trigger: {pkg} · @{sock}"),
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            cw - 28.0 * dp,
                        ),
                        tr.x + 14.0 * dp,
                        tr.y + 18.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.support_success, ss_alpha),
                    );
                }
                y += th + gap;
            }

            // Execution Logs
            if !setup.logs.is_empty() {
                let visible_logs = setup.logs.iter().rev().take(6).collect::<Vec<_>>();
                let lh = (24.0 * dp + visible_logs.len() as f32 * 18.0 * dp).round();
                let lr = Rect::new(x0, y, cw, lh);
                if is_visible(lr, clip) {
                    dl.fill_rect(lr, alpha_scale(card_bg, ss_alpha));
                    let mut ly = lr.y + 12.0 * dp;
                    for line in visible_logs.into_iter().rev() {
                        dl.draw_text(
                            &truncate_to_width(
                                line,
                                FontFace::PlexMonoRegular,
                                (10.0 * dp).round(),
                                cw - 28.0 * dp,
                            ),
                            lr.x + 14.0 * dp,
                            ly,
                            FontFace::PlexMonoRegular,
                            (10.0 * dp).round(),
                            alpha_scale(pal.text_secondary, ss_alpha),
                        );
                        ly += 18.0 * dp;
                    }
                }
                y += lh + 16.0 * dp;
            }

            if setup.completed {
                let btn_w = ((cw - gap) * 0.5).max(100.0);
                let btn_h = (46.0 * dp).round();
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, btn_w, btn_h),
                    s.exit_aura,
                    CarbonIcon::Exit,
                    alpha_scale(pal.button_secondary, ss_alpha),
                    alpha_scale(pal.layer_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::RequestExit,
                );
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0 + btn_w + gap, y, btn_w, btn_h),
                    s.setup_launch_suite_btn,
                    CarbonIcon::ArrowRight,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::SetupLaunchSuite,
                );
                y += btn_h + 16.0 * dp;
            }
        }
    }

    (y + scroll_y) - vp.y
}

/// 4-Step IBM Carbon Multi-Step Installer Wizard (Pre-Flight -> Options -> Review -> Install).
#[allow(clippy::too_many_arguments)]
fn render_installer_wizard(
    dl: &mut DisplayList,
    app: &AuraApp,
    session: &InstallerSession,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    if ss_alpha <= 0.01 {
        return 0.0;
    }
    let mut y = vp.y + pad - scroll_y;
    let card_bg = card_surface(pal, app);

    // 1. IBM Carbon 4-Step Progress Indicator Bar
    let steps = ["1 PREFLIGHT", "2 OPTIONS", "3 REVIEW", "4 INSTALL"];
    let cur_idx = session.step.index();
    let seg_gap = (2.0 * dp).max(1.0);
    let seg_w = (cw - seg_gap * 3.0) / 4.0;
    let seg_h = (36.0 * dp).round();
    for (i, label) in steps.iter().enumerate() {
        let r = Rect::new(x0 + i as f32 * (seg_w + seg_gap), y, seg_w, seg_h);
        if is_visible(r, clip) {
            let done = i < cur_idx || session.step == InstallerStep::Completed;
            let active = i == cur_idx && session.step != InstallerStep::Completed;
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            let rail_col = if done {
                pal.support_success
            } else if active {
                pal.interactive
            } else {
                pal.border_subtle
            };
            dl.fill_rect(
                Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                alpha_scale(rail_col, ss_alpha),
            );
            let fit = truncate_to_width(
                label,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                r.w - 10.0 * dp,
            );
            let tw = measure_text(&fit, FontFace::PlexMonoRegular, (10.0 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - tw) * 0.5).max(4.0),
                r.y + 13.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(
                    if active || done {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
        }
    }
    y += seg_h + 12.0 * dp;

    // 2. Package Summary Header Card
    let hdr_h = (82.0 * dp).round();
    let hdr_rect = Rect::new(x0, y, cw, hdr_h);
    if is_visible(hdr_rect, clip) {
        dl.fill_rect(hdr_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(hdr_rect.x, hdr_rect.y, (3.0 * dp).round(), hdr_rect.h),
            alpha_scale(pal.interactive, ss_alpha),
        );
        let badge_w = (76.0 * dp).round();
        let badge_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                hdr_rect.x + hdr_rect.w - badge_w - 14.0 * dp,
                hdr_rect.y + 14.0 * dp,
                badge_w,
                badge_h,
            ),
            session.manifest.package_kind.badge(),
            alpha_scale(pal.tag_blue_bg, ss_alpha),
            alpha_scale(pal.tag_blue_fg, ss_alpha),
            dp,
        );
        let title_w = (hdr_rect.w - badge_w - 36.0 * dp).max(80.0);
        dl.draw_text(
            &truncate_to_width(
                &session.manifest.name,
                FontFace::PlexSansMedium,
                (17.0 * dp).round(),
                title_w,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (17.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let meta = format!(
            "v{} · {} · {}",
            session.manifest.version,
            session.manifest.author,
            session
                .sha256_short
                .as_deref()
                .map_or("TEMPLATE".to_string(), |h| format!("SHA256:{h}"))
        );
        dl.draw_text(
            &truncate_to_width(
                &meta,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                hdr_rect.w - 32.0 * dp,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 42.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        dl.draw_text(
            &truncate_to_width(
                &session.manifest.description,
                FontFace::PlexSansRegular,
                (11.5 * dp).round(),
                hdr_rect.w - 32.0 * dp,
            ),
            hdr_rect.x + 16.0 * dp,
            hdr_rect.y + 60.0 * dp,
            FontFace::PlexSansRegular,
            (11.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += hdr_h + 14.0 * dp;

    // 2b. Compact IBM Carbon Storage Budget Bar (live net-delta per partition)
    let show_budget = session.manifest.compat.partition_space_guard.is_some()
        || session.options.iter().any(|i| i.size_mb > 0);
    if show_budget {
        let bud_h = (74.0 * dp).round();
        let bud_r = Rect::new(x0, y, cw, bud_h);
        if is_visible(bud_r, clip) {
            dl.fill_rect(bud_r, alpha_scale(card_bg, ss_alpha));
            let strat_col = match session.resolution.effective_strategy {
                InstallStrategy::NativePartition => pal.support_success,
                InstallStrategy::SmartDataSplit => pal.support_info,
                InstallStrategy::SystemlessOverlay => ibm::CYAN_40,
                InstallStrategy::SuperResizeRequired => pal.support_warning,
            };
            dl.fill_rect(
                Rect::new(bud_r.x, bud_r.y, (3.0 * dp).round(), bud_r.h),
                alpha_scale(strat_col, ss_alpha),
            );
            dl.draw_text(
                "LIVE NET-DELTA STORAGE BUDGET",
                bud_r.x + 12.0 * dp,
                bud_r.y + 8.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            let st_tag = session.resolution.effective_strategy.badge();
            let st_w = (72.0 * dp).round();
            draw_carbon_tag(
                dl,
                Rect::new(
                    bud_r.x + bud_r.w - st_w - 10.0 * dp,
                    bud_r.y + 6.0 * dp,
                    st_w,
                    (18.0 * dp).round(),
                ),
                st_tag,
                alpha_scale(pal.tag_blue_bg, ss_alpha),
                alpha_scale(pal.tag_blue_fg, ss_alpha),
                dp,
            );
            let col_w = (bud_r.w - 24.0 * dp) / 3.0;
            let budgets = [
                &session.resolution.product,
                &session.resolution.system_ext,
                &session.resolution.data,
            ];
            for (ci, b) in budgets.iter().enumerate() {
                let bx = bud_r.x + 12.0 * dp + ci as f32 * col_w;
                let by = bud_r.y + 30.0 * dp;
                let sign = if b.net_delta_mb >= 0 { "+" } else { "" };
                let stat_col = if b.read_only_fs && b.gross_required_mb > 0 {
                    pal.support_warning
                } else if b.fits {
                    pal.support_success
                } else {
                    ibm::RED_50
                };
                dl.draw_text(
                    &format!("{} {}{}M", b.partition, sign, b.net_delta_mb),
                    bx,
                    by,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(stat_col, ss_alpha),
                );
                let sub = if b.read_only_fs {
                    "EROFS (RO)".to_string()
                } else if b.reclaimed_aosp_mb > 0 {
                    format!("free {}M (-{}M)", b.free_mb, b.reclaimed_aosp_mb)
                } else {
                    format!("free {}M", b.free_mb)
                };
                dl.draw_text(
                    &truncate_to_width(
                        &sub,
                        FontFace::PlexMonoRegular,
                        (9.5 * dp).round(),
                        col_w - 6.0 * dp,
                    ),
                    bx,
                    by + 16.0 * dp,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                let bar_w = (col_w - 10.0 * dp).max(24.0);
                let used_ratio = if b.free_mb == 0 {
                    1.0
                } else {
                    (b.net_delta_mb.max(0) as f32 / b.free_mb as f32).clamp(0.0, 1.0)
                };
                dl.fill_rect(
                    Rect::new(bx, by + 33.0 * dp, bar_w, (4.0 * dp).round()),
                    alpha_scale(pal.layer_02, ss_alpha),
                );
                dl.fill_rect(
                    Rect::new(bx, by + 33.0 * dp, bar_w * used_ratio, (4.0 * dp).round()),
                    alpha_scale(stat_col, ss_alpha),
                );
            }
        }
        y += bud_h + 10.0 * dp;
    }

    // 2c. 3-Way Space/EROFS Action Card (Step 1 & Step 2 when space tight or EROFS)
    let needs_three_way = matches!(
        session.step,
        InstallerStep::Preflight | InstallerStep::Configure
    ) && (session.resolution.product.read_only_fs
        || !session.resolution.product.fits
        || session.resolution.system_ext.read_only_fs
        || !session.resolution.system_ext.fits
        || session.resolution.recommended_strategy != InstallStrategy::NativePartition);
    if needs_three_way {
        let card_h = (88.0 * dp).round();
        let card_r = Rect::new(x0, y, cw, card_h);
        if is_visible(card_r, clip) {
            dl.fill_rect(card_r, alpha_scale(pal.layer_selected, ss_alpha));
            dl.fill_rect(
                Rect::new(card_r.x, card_r.y, (3.0 * dp).round(), card_r.h),
                alpha_scale(pal.support_warning, ss_alpha),
            );
            dl.draw_text(
                "STORAGE / EROFS MITIGATION — CHOOSE STRATEGY",
                card_r.x + 12.0 * dp,
                card_r.y + 8.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.support_warning, ss_alpha),
            );
            let ab_gap = (6.0 * dp).round();
            let ab_w = (card_r.w - 24.0 * dp - ab_gap * 2.0) / 3.0;
            let ab_h = (44.0 * dp).round();
            let ab_y = card_r.y + 32.0 * dp;
            let choices = [
                (
                    "Smart-Split",
                    InstallStrategy::SmartDataSplit,
                    UiAction::InstallerSetStrategy(InstallStrategy::SmartDataSplit),
                ),
                (
                    "Overlay",
                    InstallStrategy::SystemlessOverlay,
                    UiAction::InstallerSetStrategy(InstallStrategy::SystemlessOverlay),
                ),
                (
                    "Super-Resize",
                    InstallStrategy::SuperResizeRequired,
                    UiAction::InstallerOpenSuperResize,
                ),
            ];
            for (ci, (lbl, st, act)) in choices.iter().enumerate() {
                let active = session.resolution.effective_strategy == *st;
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(
                        card_r.x + 12.0 * dp + ci as f32 * (ab_w + ab_gap),
                        ab_y,
                        ab_w,
                        ab_h,
                    ),
                    lbl,
                    CarbonIcon::Install,
                    alpha_scale(
                        if active {
                            pal.interactive
                        } else {
                            pal.button_secondary
                        },
                        ss_alpha,
                    ),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    act.clone(),
                );
            }
        }
        y += card_h + 12.0 * dp;
    }

    let btn_h = (48.0 * dp).round();
    let btn_gap = (8.0 * dp).round();
    let half_w = (cw - btn_gap) * 0.5;

    match session.step {
        InstallerStep::Preflight => {
            dl.draw_text(
                "PRE-FLIGHT COMPATIBILITY GUARD",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let row_h = (56.0 * dp).round();
            for chk in &session.checks {
                let r = Rect::new(x0, y, cw, row_h);
                if is_visible(r, clip) {
                    dl.fill_rect(r, alpha_scale(card_bg, ss_alpha));
                    let (tbg, tfg) = match chk.status {
                        CheckStatus::Pass => (pal.tag_green_bg, pal.tag_green_fg),
                        CheckStatus::Warn => (pal.tag_blue_bg, pal.support_warning),
                        CheckStatus::Fail => (ibm::RED_60, ibm::WHITE),
                    };
                    let tag_w = (54.0 * dp).round();
                    let tag_h = (22.0 * dp).round();
                    draw_carbon_tag(
                        dl,
                        Rect::new(
                            r.x + r.w - tag_w - 14.0 * dp,
                            r.y + ((r.h - tag_h) * 0.5).round(),
                            tag_w,
                            tag_h,
                        ),
                        chk.status.tag(),
                        alpha_scale(tbg, ss_alpha),
                        alpha_scale(tfg, ss_alpha),
                        dp,
                    );
                    let tw = (r.w - tag_w - 36.0 * dp).max(80.0);
                    dl.draw_text(
                        &chk.label,
                        r.x + 14.0 * dp,
                        r.y + 10.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &chk.detail,
                            FontFace::PlexSansRegular,
                            (13.0 * dp).round(),
                            tw,
                        ),
                        r.x + 14.0 * dp,
                        r.y + 28.0 * dp,
                        FontFace::PlexSansRegular,
                        (13.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    dl.fill_rect(
                        Rect::new(
                            r.x,
                            r.y + r.h - (1.0 * dp).max(1.0),
                            r.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, ss_alpha),
                    );
                }
                y += row_h;
            }
            y += 14.0 * dp;

            if app.wifi_ui.enabled {
                y = render_recovery_wifi_card(dl, app, pal, x0, y, cw, dp, ss_alpha, clip, hits);
                y += 14.0 * dp;
            }

            // Dry-Run vs Live Install Mode Toggle Card
            let mode_h = (58.0 * dp).round();
            let mode_r = Rect::new(x0, y, cw, mode_h);
            if is_visible(mode_r, clip) {
                dl.fill_rect(mode_r, alpha_scale(pal.layer_selected, ss_alpha));
                dl.fill_rect(
                    Rect::new(mode_r.x, mode_r.y, (3.0 * dp).round(), mode_r.h),
                    alpha_scale(
                        if session.dry_run {
                            pal.support_info
                        } else {
                            pal.support_warning
                        },
                        ss_alpha,
                    ),
                );
                let mode_tag = if session.dry_run {
                    "DRY-RUN SAFE"
                } else {
                    "LIVE INSTALL"
                };
                let tag_w = (108.0 * dp).round();
                let tag_h = (24.0 * dp).round();
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        mode_r.x + mode_r.w - tag_w - 14.0 * dp,
                        mode_r.y + ((mode_r.h - tag_h) * 0.5).round(),
                        tag_w,
                        tag_h,
                    ),
                    mode_tag,
                    alpha_scale(
                        if session.dry_run {
                            pal.tag_blue_bg
                        } else {
                            ibm::RED_60
                        },
                        ss_alpha,
                    ),
                    alpha_scale(
                        if session.dry_run {
                            pal.tag_blue_fg
                        } else {
                            ibm::WHITE
                        },
                        ss_alpha,
                    ),
                    dp,
                );
                dl.draw_text(
                    "EXECUTION MODE",
                    mode_r.x + 14.0 * dp,
                    mode_r.y + 10.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_helper, ss_alpha),
                );
                let hint = if session.source_zip.is_some() {
                    if session.dry_run {
                        "Tap to switch to Live Install (/data/adb/modules_update)"
                    } else {
                        "Live staging active — tap to switch back to Safe Dry-Run"
                    }
                } else {
                    "Template preview locked to Safe Dry-Run (0 bytes modified)"
                };
                dl.draw_text(
                    &truncate_to_width(
                        hint,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        (mode_r.w - tag_w - 36.0 * dp).max(80.0),
                    ),
                    mode_r.x + 14.0 * dp,
                    mode_r.y + 30.0 * dp,
                    FontFace::PlexSansRegular,
                    (12.0 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                if session.source_zip.is_some() {
                    hits.push((clip_rect(mode_r, clip), UiAction::InstallerToggleDryRun));
                }
            }
            y += mode_h + 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Close",
                CarbonIcon::Exit,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerClose,
            );
            let can_continue = !session.has_blocking_failure() || session.dry_run;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
                if session.options.is_empty() {
                    "Review"
                } else {
                    "Configure"
                },
                CarbonIcon::ArrowRight,
                alpha_scale(
                    if can_continue {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(
                    if can_continue {
                        pal.text_on_color
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
                dp,
                clip,
                hits,
                UiAction::InstallerNext,
            );
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Configure => {
            dl.draw_text(
                "SELECT FEATURES & CONFIGURATION",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let row_h = (74.0 * dp).round();
            if let Some(note) = &session.last_resolver_note {
                let note_h = (28.0 * dp).round();
                let nr = Rect::new(x0, y, cw, note_h);
                if is_visible(nr, clip) {
                    dl.fill_rect(nr, alpha_scale(pal.tag_blue_bg, ss_alpha));
                    dl.draw_text(
                        &truncate_to_width(
                            note,
                            FontFace::PlexMonoRegular,
                            (10.0 * dp).round(),
                            nr.w - 20.0 * dp,
                        ),
                        nr.x + 10.0 * dp,
                        nr.y + 8.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.0 * dp).round(),
                        alpha_scale(pal.tag_blue_fg, ss_alpha),
                    );
                }
                y += note_h + 6.0 * dp;
            }
            for (idx, opt) in session.options.iter().enumerate() {
                if let Some((_, hdr)) = session.section_headers.iter().find(|(s, _)| *s == idx) {
                    dl.draw_text(
                        &hdr.to_ascii_uppercase(),
                        x0,
                        y + 6.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.link_primary, ss_alpha),
                    );
                    y += 22.0 * dp;
                }
                let r = Rect::new(x0, y, cw, row_h);
                let pressed =
                    app.pressed_action.as_ref() == Some(&UiAction::InstallerToggleOption(idx));
                if is_visible(r, clip) {
                    let bg = if pressed {
                        pal.layer_hover
                    } else if opt.selected {
                        pal.layer_selected
                    } else {
                        card_bg
                    };
                    dl.fill_rect(r, alpha_scale(bg, ss_alpha));
                    if opt.selected {
                        dl.fill_rect(
                            Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                            alpha_scale(pal.interactive, ss_alpha),
                        );
                    }
                    dl.fill_rect(
                        Rect::new(
                            r.x,
                            r.y + r.h - (1.0 * dp).max(1.0),
                            r.w,
                            (1.0 * dp).max(1.0),
                        ),
                        alpha_scale(pal.border_subtle, ss_alpha),
                    );

                    // Crisp IBM Carbon Checkbox (0px square) or Radio indicator
                    let ctl_sz = (18.0 * dp).round();
                    let cx = r.x + 16.0 * dp;
                    let cy = r.y + ((r.h - ctl_sz) * 0.5).round();
                    if opt.radio_group.is_some() {
                        let rad = ctl_sz * 0.5;
                        dl.stroke_circle(
                            cx + rad,
                            cy + rad,
                            rad,
                            (1.8 * dp).max(1.4),
                            alpha_scale(
                                if opt.selected {
                                    pal.interactive
                                } else {
                                    pal.border_strong
                                },
                                ss_alpha,
                            ),
                        );
                        if opt.selected {
                            dl.fill_circle(
                                cx + rad,
                                cy + rad,
                                rad * 0.52,
                                alpha_scale(pal.interactive, ss_alpha),
                            );
                        }
                    } else {
                        let box_r = Rect::new(cx, cy, ctl_sz, ctl_sz);
                        if opt.selected {
                            dl.fill_rect(box_r, alpha_scale(pal.interactive, ss_alpha));
                            draw_icon(
                                dl,
                                CarbonIcon::Checkmark,
                                box_r.x + 2.0 * dp,
                                box_r.y + 2.0 * dp,
                                ctl_sz - 4.0 * dp,
                                alpha_scale(pal.text_on_color, ss_alpha),
                            );
                        } else {
                            dl.stroke_rect(
                                box_r,
                                (1.6 * dp).max(1.2),
                                alpha_scale(pal.border_strong, ss_alpha),
                            );
                        }
                    }

                    let tx = cx + ctl_sz + 14.0 * dp;
                    let badge_label = if session
                        .resolution
                        .smart_split_offloaded_ids
                        .iter()
                        .any(|id| id == &opt.id)
                    {
                        Some("DATA".to_string())
                    } else if session
                        .resolution
                        .blocked_conflicts
                        .iter()
                        .any(|(id, _)| id == &opt.id)
                    {
                        Some("BLOCK".to_string())
                    } else if opt.size_mb > 0 {
                        Some(format!("{} MB", opt.size_mb))
                    } else {
                        opt.badge.clone()
                    };
                    let badge_space = if badge_label.is_some() {
                        76.0 * dp
                    } else {
                        14.0 * dp
                    };
                    let text_w = (r.w - (tx - r.x) - badge_space - 12.0 * dp).max(80.0);
                    if let Some(badge) = &badge_label {
                        let bw = (68.0 * dp).round();
                        let bh = (20.0 * dp).round();
                        draw_carbon_tag(
                            dl,
                            Rect::new(r.x + r.w - bw - 12.0 * dp, r.y + 12.0 * dp, bw, bh),
                            badge,
                            alpha_scale(
                                if badge == "BLOCK" {
                                    ibm::RED_60
                                } else if badge == "DATA" {
                                    pal.tag_blue_bg
                                } else {
                                    pal.tag_gray_bg
                                },
                                ss_alpha,
                            ),
                            alpha_scale(
                                if badge == "BLOCK" {
                                    ibm::WHITE
                                } else if badge == "DATA" {
                                    pal.tag_blue_fg
                                } else {
                                    pal.tag_gray_fg
                                },
                                ss_alpha,
                            ),
                            dp,
                        );
                    }
                    dl.draw_text(
                        &truncate_to_width(
                            &opt.title,
                            FontFace::PlexSansMedium,
                            (14.0 * dp).round(),
                            text_w,
                        ),
                        tx,
                        r.y + 12.0 * dp,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    let sub_line = if let Some(prop) = &opt.prop_override {
                        format!("{} · {prop}", opt.subtitle)
                    } else {
                        opt.subtitle.clone()
                    };
                    dl.draw_text(
                        &truncate_to_width(
                            &sub_line,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            (r.w - (tx - r.x) - 16.0 * dp).max(80.0),
                        ),
                        tx,
                        r.y + 39.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_secondary, ss_alpha),
                    );
                    hits.push((clip_rect(r, clip), UiAction::InstallerToggleOption(idx)));
                }
                y += row_h;
            }
            y += 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Back",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerBack,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
                "Review",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerNext,
            );
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Review => {
            dl.draw_text(
                "INSTALLATION SUMMARY",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;

            let selected = session.selected_options();
            let props = session.selected_prop_overrides();
            let target_dest = if session.manifest.package_kind == PackageKind::CustomRom {
                format!("Inactive A/B Slot {}", session.target_slot(&app.telemetry))
            } else {
                match session.resolution.effective_strategy {
                    InstallStrategy::SystemlessOverlay => {
                        format!("/data/adb/modules_update/{}", session.manifest.id)
                    }
                    InstallStrategy::SmartDataSplit => "/product + /data/app (Smart-Split)".into(),
                    InstallStrategy::SuperResizeRequired => {
                        "aura-super Smart-Resize (backup required)".into()
                    }
                    InstallStrategy::NativePartition => {
                        if show_budget {
                            "/product & /system_ext + addon.d-v2".into()
                        } else {
                            format!("/data/adb/modules_update/{}", session.manifest.id)
                        }
                    }
                }
            };
            let extra_rows =
                usize::from(show_budget) + usize::from(session.resolution.total_download_kb > 0);
            let card_h =
                (128.0 * dp + ((props.len().min(4) + extra_rows) as f32) * 24.0 * dp).round();
            let sum_r = Rect::new(x0, y, cw, card_h);
            if is_visible(sum_r, clip) {
                dl.fill_rect(sum_r, alpha_scale(card_bg, ss_alpha));
                dl.fill_rect(
                    Rect::new(sum_r.x, sum_r.y, (3.0 * dp).round(), sum_r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
                let mut ly = sum_r.y + 14.0 * dp;
                let mut rows = vec![
                    (
                        "MODE",
                        if session.dry_run {
                            "Safe Dry-Run (verification only, 0 bytes written)".to_string()
                        } else {
                            "Live Atomic Staging (applies cleanly on reboot)".to_string()
                        },
                    ),
                    ("TARGET", target_dest),
                    (
                        "OPTIONS",
                        format!(
                            "{} of {} items selected",
                            selected.len(),
                            session.options.len()
                        ),
                    ),
                ];
                if show_budget {
                    rows.push((
                        "SURVIVAL",
                        format!(
                            "{} · {} AOSP path(s) replaced",
                            session.resolution.effective_strategy.label(),
                            session.resolution.replaced_aosp_paths.len()
                        ),
                    ));
                }
                if session.resolution.total_download_kb > 0 {
                    rows.push((
                        "DOWNLOAD",
                        format!(
                            "{:.1} MB (Ed25519 + SHA-256 chunks)",
                            session.resolution.total_download_kb as f32 / 1024.0
                        ),
                    ));
                }
                for (k, v) in rows {
                    dl.draw_text(
                        k,
                        sum_r.x + 14.0 * dp,
                        ly,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &v,
                            FontFace::PlexSansMedium,
                            (12.5 * dp).round(),
                            sum_r.w - 110.0 * dp,
                        ),
                        sum_r.x + 92.0 * dp,
                        ly - 1.0 * dp,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    ly += 28.0 * dp;
                }
                if !props.is_empty() {
                    ly += 4.0 * dp;
                    for p in props.iter().take(4) {
                        dl.draw_text(
                            &truncate_to_width(
                                &format!("+ {p}"),
                                FontFace::PlexMonoRegular,
                                (11.0 * dp).round(),
                                sum_r.w - 28.0 * dp,
                            ),
                            sum_r.x + 14.0 * dp,
                            ly,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            alpha_scale(pal.link_primary, ss_alpha),
                        );
                        ly += 20.0 * dp;
                    }
                }
            }
            y += card_h + 18.0 * dp;

            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Back",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::InstallerBack,
            );
            let start_rect = Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h);
            let rom_locked_badge =
                if !session.dry_run && session.manifest.package_kind == PackageKind::CustomRom {
                    app.capability_availability(CapabilityId::CustomRomKernelGsiInstall)
                        .badge()
                } else {
                    None
                };
            if let Some(badge) = rom_locked_badge {
                draw_disabled_carbon_button(
                    dl,
                    start_rect,
                    "Install Now",
                    badge,
                    CapabilityId::CustomRomKernelGsiInstall,
                    pal,
                    dp,
                    ss_alpha,
                    clip,
                    hits,
                );
            } else {
                draw_carbon_button(
                    dl,
                    app,
                    start_rect,
                    if session.dry_run {
                        "Run Dry-Run"
                    } else {
                        "Install Now"
                    },
                    CarbonIcon::Install,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::InstallerStart,
                );
            }
            y += btn_h + 24.0 * dp;
        }
        InstallerStep::Executing | InstallerStep::Completed => {
            let status_col = if session.step == InstallerStep::Completed {
                if session.succeeded {
                    pal.support_success
                } else {
                    ibm::RED_50
                }
            } else {
                pal.interactive
            };
            let prog_h = (64.0 * dp).round();
            let prog_r = Rect::new(x0, y, cw, prog_h);
            if is_visible(prog_r, clip) {
                dl.fill_rect(prog_r, alpha_scale(card_bg, ss_alpha));
                let pct = (session.progress * 100.0).round() as u32;
                let lbl = if session.step == InstallerStep::Completed {
                    if session.succeeded {
                        "INSTALLATION COMPLETE".to_string()
                    } else {
                        "INSTALLATION HALTED BY SAFETY GUARD".to_string()
                    }
                } else {
                    format!("INSTALLING · {pct}%")
                };
                dl.draw_text(
                    &lbl,
                    prog_r.x + 14.0 * dp,
                    prog_r.y + 13.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(status_col, ss_alpha),
                );
                let pct_s = format!("{pct}%");
                let pw = measure_text(&pct_s, FontFace::PlexMonoRegular, (11.5 * dp).round());
                dl.draw_text(
                    &pct_s,
                    prog_r.x + prog_r.w - pw - 14.0 * dp,
                    prog_r.y + 13.0 * dp,
                    FontFace::PlexMonoRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let track = Rect::new(
                    prog_r.x + 14.0 * dp,
                    prog_r.y + 40.0 * dp,
                    prog_r.w - 28.0 * dp,
                    (8.0 * dp).round(),
                );
                dl.fill_rect(track, alpha_scale(pal.layer_02, ss_alpha));
                dl.fill_rect(
                    Rect::new(
                        track.x,
                        track.y,
                        track.w * session.progress.clamp(0.0, 1.0),
                        track.h,
                    ),
                    alpha_scale(status_col, ss_alpha),
                );
            }
            y += prog_h + 12.0 * dp;

            // IBM Carbon Terminal Log Console (`IBM Plex Mono`)
            let line_h = (20.0 * dp).round();
            let visible_logs = session.logs.len().clamp(6, 14);
            let term_h = (24.0 * dp + visible_logs as f32 * line_h).round();
            let term_r = Rect::new(x0, y, cw, term_h);
            if is_visible(term_r, clip) {
                dl.fill_rect(term_r, alpha_scale(ibm::GRAY_100, ss_alpha));
                dl.stroke_rect(
                    term_r,
                    (1.0 * dp).max(1.0),
                    alpha_scale(pal.border_subtle, ss_alpha),
                );
                let start_idx = session.logs.len().saturating_sub(14);
                let mut ly = term_r.y + 12.0 * dp;
                for line in &session.logs[start_idx..] {
                    let col = if line.starts_with("[OK]") {
                        ibm::GREEN_40
                    } else if line.starts_with("[ERR]") || line.starts_with("[GUARD]") {
                        ibm::RED_50
                    } else if line.starts_with("[SAFE]") {
                        ibm::YELLOW_30
                    } else if line.trim_start().starts_with('+') {
                        ibm::CYAN_40
                    } else {
                        ibm::GRAY_20
                    };
                    dl.draw_text(
                        &truncate_to_width(
                            line,
                            FontFace::PlexMonoRegular,
                            (11.0 * dp).round(),
                            term_r.w - 24.0 * dp,
                        ),
                        term_r.x + 12.0 * dp,
                        ly,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(col, ss_alpha),
                    );
                    ly += line_h;
                }
            }
            y += term_h + 18.0 * dp;

            if session.step == InstallerStep::Completed {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw.min(280.0 * dp), btn_h),
                    "Done",
                    CarbonIcon::Checkmark,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::InstallerClose,
                );
                y += btn_h + 24.0 * dp;
            }
        }
    }

    (y + scroll_y) - vp.y
}

fn render_system(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let vt = app.view_transition.raw_progress();
    let hdr_k = stagger_progress(vt, 0, 0.0, 0.55, IbmCurve::ExpressiveEntrance);
    let (s_slide, ss_alpha) = part_curve(ss, 1);
    let part_l = -s_slide * (vp.w * 0.78 + 48.0 * dp);
    let part_r = s_slide * (vp.w * 0.78 + 48.0 * dp);
    let mut y = vp.y + pad - scroll_y;
    let s = app.strings();
    let card_bg = card_surface(pal, app);

    y = draw_page_header_limited(
        dl,
        app,
        NavTab::System,
        x0 + (1.0 - hdr_k) * app.tab_direction * (14.0 * dp),
        y - ss * (110.0 * dp),
        cw,
        "IBM DESIGN LANGUAGE",
        s.system_title,
        s.system_sub,
        pal,
        dp,
        hdr_k * ss_alpha,
    );
    y = draw_capability_notice_banner(dl, app, x0, y, cw, pal, card_bg, dp, clip, ss_alpha);

    // 1. Official 4 IBM Carbon Themes (`Gray 100`, `Gray 90`, `Gray 10`, `White`)
    dl.draw_text(
        &s.theme_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let t_cols = if cw >= 520.0 * dp { 4 } else { 2 };
    let gap = (4.0 * dp).round();
    let tw = (cw - gap * (t_cols as f32 - 1.0)) / t_cols as f32;
    let th = (76.0 * dp).round();
    for (idx, theme) in ThemeId::ALL.iter().enumerate() {
        let tk_in = stagger_progress(vt, idx + 1, 0.045, 0.52, IbmCurve::ExpressiveEntrance);
        let tk = tk_in * ss_alpha;
        let col = idx % t_cols;
        let side_dx = if col * 2 < t_cols { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (tw + gap) + side_dx,
            y + (idx / t_cols) as f32 * (th + gap) + (1.0 - tk_in) * (12.0 * dp),
            tw,
            th,
        );
        let active = app.theme == *theme;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetTheme(*theme));
        if tk > 0.01 && is_visible(r, clip) {
            let tp = theme.palette();
            let bg = if pressed { pal.layer_hover } else { card_bg };
            dl.fill_rect(r, alpha_scale(bg, tk));
            if active {
                dl.fill_rect(
                    Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                    alpha_scale(pal.interactive, tk),
                );
            }
            let sw = (16.0 * dp).round();
            let sy = r.y + 14.0 * dp;
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp, sy, sw, sw),
                alpha_scale(tp.background, tk),
            );
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp + sw, sy, sw, sw),
                alpha_scale(tp.layer_01, tk),
            );
            dl.fill_rect(
                Rect::new(r.x + 14.0 * dp + sw * 2.0, sy, sw, sw),
                alpha_scale(tp.interactive, tk),
            );

            dl.draw_text(
                theme.label(),
                r.x + 14.0 * dp,
                r.y + 40.0 * dp,
                if active {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (14.0 * dp).round(),
                alpha_scale(pal.text_primary, tk),
            );
            dl.draw_text(
                theme.code(),
                r.x + r.w - 48.0 * dp,
                r.y + 14.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.link_primary
                    } else {
                        pal.text_helper
                    },
                    tk,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetTheme(*theme)));
        }
    }
    y += ThemeId::ALL.len().div_ceil(t_cols) as f32 * (th + gap) + 20.0 * dp;

    // 2. IBM Kinetic Canvas Controls (`Dynamic 120Hz` / `Static Carbon` + Fullscreen Showcase)
    dl.draw_text(
        &s.kinetic_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rh = (48.0 * dp).round();
    let kw = (cw - gap * 2.0) / 3.0;
    for (idx, (en, lbl)) in [(true, s.kinetic_dynamic), (false, s.kinetic_minimal)]
        .iter()
        .enumerate()
    {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (kw + gap) + side_dx, y, kw, rh);
        let active = app.kinetic.enabled == *en;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                r.w - 16.0 * dp,
            );
            let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetKineticBg(*en)));
        }
    }
    let show_rect = Rect::new(x0 + 2.0 * (kw + gap) + part_r, y, kw, rh);
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            show_rect,
            s.open_showcase,
            CarbonIcon::Orbit,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ToggleShowcase,
        );
    }
    y += rh + 20.0 * dp;

    // 2b. IBM Kinetic Screensaver (Toggle ON/OFF + Preview + Timeout 15s / 30s / 60s / 2m)
    dl.draw_text(
        &s.screensaver_section.to_uppercase(),
        x0 + part_r,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    for (idx, (en, lbl)) in [(true, s.screensaver_on), (false, s.screensaver_off)]
        .iter()
        .enumerate()
    {
        let r = Rect::new(
            x0 + idx as f32 * (kw + gap) + if idx == 0 { part_l } else { part_r },
            y,
            kw,
            rh,
        );
        let active = app.screensaver_enabled == *en;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                r.w - 14.0 * dp,
            );
            let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScreensaverEnabled(*en)));
        }
    }
    let prev_rect = Rect::new(x0 + 2.0 * (kw + gap) + part_r, y, kw, rh);
    draw_carbon_button(
        dl,
        app,
        prev_rect,
        s.screensaver_preview,
        CarbonIcon::ArrowRight,
        alpha_scale(pal.button_secondary, ss_alpha),
        pal.layer_hover,
        alpha_scale(pal.text_on_color, ss_alpha),
        dp,
        clip,
        hits,
        UiAction::PreviewScreensaver,
    );
    y += rh + gap;

    let timeouts = [
        (15.0f32, "15s"),
        (30.0, "30s"),
        (60.0, "60s"),
        (120.0, "2m"),
    ];
    let tow = (cw - gap * 3.0) / 4.0;
    for (idx, (sec, lbl)) in timeouts.iter().enumerate() {
        let side_dx = if idx < 2 { part_l } else { part_r };
        let r = Rect::new(
            x0 + idx as f32 * (tow + gap) + side_dx,
            y,
            tow,
            (42.0 * dp).round(),
        );
        let active = (app.screensaver_timeout_sec - *sec).abs() < 1.0;
        if is_visible(r, clip) {
            let bg = if active && app.screensaver_enabled {
                pal.interactive
            } else {
                card_bg
            };
            dl.fill_rect(r, alpha_scale(bg, ss_alpha));
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (13.0 * dp).round());
            dl.draw_text(
                lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 13.0 * dp,
                FontFace::PlexMonoRegular,
                (13.0 * dp).round(),
                alpha_scale(
                    if active && app.screensaver_enabled {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScreensaverTimeout(*sec)));
        }
    }
    y += (42.0 * dp).round() + 8.0 * dp;

    // Unified Screensaver / Desk Instrument Style selector
    let style_opts = crate::desk_instrument::ScreensaverStyle::ALL;
    let sw = ((cw - (2.0 * dp) * 2.0) / 3.0).floor();
    for (i, st) in style_opts.iter().enumerate() {
        let sx = x0 + part_l + i as f32 * (sw + 2.0 * dp);
        let sr = Rect::new(sx, y, sw, (36.0 * dp).round());
        let active = app.screensaver_style == *st;
        if ss_alpha > 0.01 && is_visible(sr, clip) {
            dl.fill_rect(
                sr,
                alpha_scale(
                    if active && app.screensaver_enabled {
                        pal.interactive
                    } else {
                        card_bg
                    },
                    ss_alpha,
                ),
            );
            dl.stroke_rect(sr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
            let lbl = st.label();
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (11.0 * dp).round());
            dl.draw_text(
                lbl,
                sr.x + ((sr.w - lw) * 0.5).round(),
                sr.y + 11.0 * dp,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(
                    if active && app.screensaver_enabled {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(sr, clip), UiAction::SetScreensaverStyle(*st)));
        }
    }
    y += (36.0 * dp).round() + 20.0 * dp;

    // 2c. IBM Sonic Brand Audio — Master + Per-Category Android-style Toggles
    dl.draw_text(
        &s.audio_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let master_r = Rect::new(x0 + part_l, y, cw, rh);
    let master_on = app.audio.master_enabled;
    if is_visible(master_r, clip) {
        dl.fill_rect(
            master_r,
            alpha_scale(
                if master_on {
                    pal.layer_selected
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        if master_on {
            dl.fill_rect(
                Rect::new(master_r.x, master_r.y, (3.0 * dp).round(), master_r.h),
                alpha_scale(pal.interactive, ss_alpha),
            );
        }
        dl.draw_text(
            s.audio_master,
            master_r.x + 16.0 * dp,
            master_r.y + 15.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let tag_w = (54.0 * dp).round();
        let tag_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                master_r.x + master_r.w - tag_w - 14.0 * dp,
                master_r.y + ((master_r.h - tag_h) * 0.5).round(),
                tag_w,
                tag_h,
            ),
            if master_on { "ON" } else { "OFF" },
            alpha_scale(
                if master_on {
                    pal.tag_green_bg
                } else {
                    pal.tag_gray_bg
                },
                ss_alpha,
            ),
            alpha_scale(
                if master_on {
                    pal.tag_green_fg
                } else {
                    pal.tag_gray_fg
                },
                ss_alpha,
            ),
            dp,
        );
        hits.push((
            clip_rect(master_r, clip),
            UiAction::ToggleSoundCategory(SoundCategory::Master),
        ));
    }
    y += rh + gap;

    let audio_cats = [
        (SoundCategory::Splash, s.audio_splash),
        (SoundCategory::Touch, s.audio_touch),
        (SoundCategory::Transitions, s.audio_transitions),
        (SoundCategory::Screensaver, s.audio_screensaver),
    ];
    let acw = (cw - gap) * 0.5;
    let ach = (48.0 * dp).round();
    for (idx, (cat, lbl)) in audio_cats.iter().enumerate() {
        let col = idx % 2;
        let row = idx / 2;
        let side_dx = if col == 0 { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (acw + gap) + side_dx,
            y + row as f32 * (ach + gap),
            acw,
            ach,
        );
        let cat_on = app.audio.is_category_enabled(*cat);
        let eff_on = master_on && cat_on;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if eff_on { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            if eff_on {
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            let tag_w = (44.0 * dp).round();
            let tag_h = (20.0 * dp).round();
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansRegular,
                (13.0 * dp).round(),
                (r.w - tag_w - 30.0 * dp).max(40.0),
            );
            dl.draw_text(
                &fit,
                r.x + 14.0 * dp,
                r.y + 15.0 * dp,
                if eff_on {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (13.0 * dp).round(),
                alpha_scale(
                    if master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    r.x + r.w - tag_w - 10.0 * dp,
                    r.y + ((r.h - tag_h) * 0.5).round(),
                    tag_w,
                    tag_h,
                ),
                if cat_on { "ON" } else { "OFF" },
                alpha_scale(
                    if eff_on {
                        pal.tag_green_bg
                    } else {
                        pal.tag_gray_bg
                    },
                    ss_alpha,
                ),
                alpha_scale(
                    if eff_on {
                        pal.tag_green_fg
                    } else {
                        pal.tag_gray_fg
                    },
                    ss_alpha,
                ),
                dp,
            );
            hits.push((clip_rect(r, clip), UiAction::ToggleSoundCategory(*cat)));
        }
    }
    y += 2.0 * (ach + gap) + 18.0 * dp;

    // 2f. IBM Tactile Haptics & Vibration (Master + 3-level IBM strength + granular categories)
    dl.draw_text(
        &s.haptics_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let h_master_r = Rect::new(x0 + part_l, y, cw, rh);
    let h_master_on = app.haptics.master_enabled;
    if is_visible(h_master_r, clip) {
        dl.fill_rect(
            h_master_r,
            alpha_scale(
                if h_master_on {
                    pal.layer_selected
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        if h_master_on {
            dl.fill_rect(
                Rect::new(h_master_r.x, h_master_r.y, (3.0 * dp).round(), h_master_r.h),
                alpha_scale(pal.interactive, ss_alpha),
            );
        }
        dl.draw_text(
            s.haptics_master,
            h_master_r.x + 16.0 * dp,
            h_master_r.y + 15.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let tag_w = (54.0 * dp).round();
        let tag_h = (22.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                h_master_r.x + h_master_r.w - tag_w - 14.0 * dp,
                h_master_r.y + ((h_master_r.h - tag_h) * 0.5).round(),
                tag_w,
                tag_h,
            ),
            if h_master_on { "ON" } else { "OFF" },
            alpha_scale(
                if h_master_on {
                    pal.tag_green_bg
                } else {
                    pal.tag_gray_bg
                },
                ss_alpha,
            ),
            alpha_scale(
                if h_master_on {
                    pal.tag_green_fg
                } else {
                    pal.tag_gray_fg
                },
                ss_alpha,
            ),
            dp,
        );
        hits.push((
            clip_rect(h_master_r, clip),
            UiAction::ToggleHapticCategory(HapticCategory::Master),
        ));
    }
    y += rh + gap;

    let h_strengths = [
        (HapticStrength::Subtle, s.haptics_subtle),
        (HapticStrength::Balanced, s.haptics_balanced),
        (HapticStrength::Strong, s.haptics_strong),
    ];
    let hsw = (cw - gap * 2.0) / 3.0;
    let hsh = (44.0 * dp).round();
    for (idx, (strength, lbl)) in h_strengths.iter().enumerate() {
        let side_dx = if idx == 0 {
            part_l
        } else if idx == 2 {
            part_r
        } else {
            0.0
        };
        let r = Rect::new(x0 + idx as f32 * (hsw + gap) + side_dx, y, hsw, hsh);
        let active = h_master_on && app.haptics.strength == *strength;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (13.0 * dp).round(),
                (r.w - 16.0 * dp).max(36.0),
            );
            dl.draw_text(
                &fit,
                r.x + 12.0 * dp,
                r.y + 13.0 * dp,
                if active {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (13.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else if h_master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetHapticStrength(*strength)));
        }
    }
    y += hsh + gap;

    let haptic_cats = [
        (HapticCategory::Touch, s.haptics_touch),
        (HapticCategory::Confirm, s.haptics_confirm),
        (HapticCategory::Screensaver, s.haptics_screensaver),
    ];
    let hcw = (cw - gap * 2.0) / 3.0;
    for (idx, (cat, lbl)) in haptic_cats.iter().enumerate() {
        let side_dx = if idx == 0 {
            part_l
        } else if idx == 2 {
            part_r
        } else {
            0.0
        };
        let r = Rect::new(x0 + idx as f32 * (hcw + gap) + side_dx, y, hcw, ach);
        let cat_on = app.haptics.is_category_enabled(*cat);
        let eff_on = h_master_on && cat_on;
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if eff_on { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            if eff_on {
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            let tag_w = (40.0 * dp).round();
            let tag_h = (20.0 * dp).round();
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansRegular,
                (12.5 * dp).round(),
                (r.w - tag_w - 24.0 * dp).max(32.0),
            );
            dl.draw_text(
                &fit,
                r.x + 12.0 * dp,
                r.y + 15.0 * dp,
                if eff_on {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (12.5 * dp).round(),
                alpha_scale(
                    if h_master_on {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    r.x + r.w - tag_w - 8.0 * dp,
                    r.y + ((r.h - tag_h) * 0.5).round(),
                    tag_w,
                    tag_h,
                ),
                if cat_on { "ON" } else { "OFF" },
                alpha_scale(
                    if eff_on {
                        pal.tag_green_bg
                    } else {
                        pal.tag_gray_bg
                    },
                    ss_alpha,
                ),
                alpha_scale(
                    if eff_on {
                        pal.tag_green_fg
                    } else {
                        pal.tag_gray_fg
                    },
                    ss_alpha,
                ),
                dp,
            );
            hits.push((clip_rect(r, clip), UiAction::ToggleHapticCategory(*cat)));
        }
    }
    y += ach + 18.0 * dp;

    // 2g. Navigation Animation Mode (`Kinetic Flight`, `Carbon Pulse`, `3D Deck Swing`, `Instant`)
    dl.draw_text(
        &s.nav_anim_section.to_uppercase(),
        x0 + part_r,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let anim_cols = if cw >= 520.0 * dp { 4 } else { 2 };
    let anim_w = (cw - gap * (anim_cols as f32 - 1.0)) / anim_cols as f32;
    let anim_h = (44.0 * dp).round();
    for (idx, mode) in NavAnimationMode::ALL.iter().enumerate() {
        let col = idx % anim_cols;
        let row = idx / anim_cols;
        let side_dx = if col * 2 < anim_cols { part_l } else { part_r };
        let r = Rect::new(
            x0 + col as f32 * (anim_w + gap) + side_dx,
            y + row as f32 * (anim_h + gap),
            anim_w,
            anim_h,
        );
        let active = app.nav_animation == *mode;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let lbl = mode.label(app.language);
            let fit = truncate_to_width(
                lbl,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                (r.w - 16.0 * dp).max(40.0),
            );
            let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.5 * dp).round());
            dl.draw_text(
                &fit,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 13.0 * dp,
                if active {
                    FontFace::PlexSansMedium
                } else {
                    FontFace::PlexSansRegular
                },
                (12.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetNavAnimation(*mode)));
        }
    }
    y += NavAnimationMode::ALL.len().div_ceil(anim_cols) as f32 * (anim_h + gap) + 18.0 * dp;

    // 2h. Workspace Profile & First-Run Onboarding Restart (shown only when all routes are enabled)
    if NavTab::ENABLED.len() == NavTab::ALL.len() {
        dl.draw_text(
            &s.workspace_profile_section.to_uppercase(),
            x0 + part_l,
            y,
            FontFace::PlexMonoRegular,
            (11.5 * dp).round(),
            alpha_scale(pal.text_helper, ss_alpha),
        );
        y += 22.0 * dp;

        let prof_w = (cw - gap * 2.0) / 3.0;
        let prof_h = (44.0 * dp).round();
        for (idx, prof) in WorkspaceProfile::ALL.iter().enumerate() {
            let r = Rect::new(x0 + idx as f32 * (prof_w + gap), y, prof_w, prof_h);
            let active = app.onboarding.profile == *prof;
            if ss_alpha > 0.01 && is_visible(r, clip) {
                dl.fill_rect(
                    r,
                    alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
                );
                let fit = truncate_to_width(
                    prof.label(app.language),
                    FontFace::PlexSansMedium,
                    (12.0 * dp).round(),
                    (r.w - 12.0 * dp).max(40.0),
                );
                let lw = measure_text(&fit, FontFace::PlexSansMedium, (12.0 * dp).round());
                dl.draw_text(
                    &fit,
                    r.x + ((r.w - lw) * 0.5).round(),
                    r.y + 13.0 * dp,
                    if active {
                        FontFace::PlexSansMedium
                    } else {
                        FontFace::PlexSansRegular
                    },
                    (12.0 * dp).round(),
                    alpha_scale(
                        if active {
                            pal.text_on_color
                        } else {
                            pal.text_primary
                        },
                        ss_alpha,
                    ),
                );
                hits.push((clip_rect(r, clip), UiAction::SetWorkspaceProfile(*prof)));
            }
        }
        y += prof_h + 8.0 * dp;
    }
    let restart_btn = Rect::new(x0, y, cw, (40.0 * dp).round());
    if ss_alpha > 0.01 && is_visible(restart_btn, clip) {
        draw_carbon_button(
            dl,
            app,
            restart_btn,
            s.onboarding_restart_btn,
            CarbonIcon::Settings,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::OpenOnboarding,
        );
    }
    y += (40.0 * dp).round() + 10.0 * dp;
    let active_ver = if app.runtime_state.aura_version.is_empty() {
        crate::aura_build_version()
    } else {
        app.runtime_state.aura_version.as_str()
    };
    let ver_info_line = format!(
        "AURA Release: {} · Channel: {}",
        crate::format_aura_version(active_ver),
        app.ota_channel
    );
    if ss_alpha > 0.01 && is_visible(Rect::new(x0, y, cw, 20.0 * dp), clip) {
        dl.draw_text(
            &ver_info_line,
            x0,
            y,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_helper, ss_alpha),
        );
    }
    y += 18.0 * dp;
    let upd_btn = Rect::new(x0, y, cw, (40.0 * dp).round());
    if ss_alpha > 0.01 && is_visible(upd_btn, clip) {
        draw_carbon_button(
            dl,
            app,
            upd_btn,
            s.self_update_check_btn,
            CarbonIcon::Shield,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::CheckSelfUpdate,
        );
    }
    y += (40.0 * dp).round() + 18.0 * dp;

    // Conditional GitHub OTA Update Card (ONLY shown when a newer release was detected).
    if let Some(upd) = &app.available_update {
        let uh = (108.0 * dp).round();
        let urect = Rect::new(x0, y, cw, uh);
        if ss_alpha > 0.01 && is_visible(urect, clip) {
            dl.fill_rect(urect, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(urect, 1.0, alpha_scale(pal.support_success, ss_alpha));
            dl.fill_rect(
                Rect::new(urect.x, urect.y, (3.0 * dp).round(), urect.h),
                alpha_scale(pal.support_success, ss_alpha),
            );
            let title = format!("OTA: {} -> {}", upd.current_version, upd.latest_version);
            dl.draw_text(
                &title,
                urect.x + 14.0 * dp,
                urect.y + 10.0 * dp,
                FontFace::PlexMonoRegular,
                (12.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    &format!("{} · {}", upd.asset_name, upd.notes_preview),
                    FontFace::PlexSansRegular,
                    (10.5 * dp).round(),
                    (cw - 28.0 * dp).max(120.0),
                ),
                urect.x + 14.0 * dp,
                urect.y + 32.0 * dp,
                FontFace::PlexSansRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            let install_btn = Rect::new(
                urect.x + 14.0 * dp,
                urect.y + 56.0 * dp,
                (cw - 28.0 * dp).max(140.0),
                (38.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                install_btn,
                s.self_update_install_btn,
                CarbonIcon::Shield,
                alpha_scale(pal.support_success, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::ApplySelfUpdate,
            );
        }
        y += uh + 14.0 * dp;
    }

    // 3. Live Orientation Selector (`0°`, `90°`, `180°`, `270°`)
    dl.draw_text(
        &s.rotation_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rw = (cw - gap * 3.0) / 4.0;
    for (idx, rot) in Rotation::ALL.iter().enumerate() {
        let side_dx = if idx < 2 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (rw + gap) + side_dx, y, rw, rh);
        let active = app.rotation == *rot;
        let pressed = app.pressed_action.as_ref() == Some(&UiAction::SetRotation(*rot));
        if ss_alpha > 0.01 && is_visible(r, clip) {
            let bg = if pressed {
                pal.interactive_hover
            } else if active {
                pal.interactive
            } else {
                card_bg
            };
            dl.fill_rect(r, alpha_scale(bg, ss_alpha));
            let lbl = format!("{}°", rot.degrees());
            let lw = measure_text(&lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            dl.draw_text(
                &lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                alpha_scale(
                    if active || pressed {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetRotation(*rot)));
        }
    }
    y += rh + 20.0 * dp;

    // 4. UI Scale (`85%`, `100%`, `115%`)
    dl.draw_text(
        &s.scale_section.to_uppercase(),
        x0 + part_r,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let scales = [(0.85f32, "85%"), (1.0f32, "100%"), (1.15f32, "115%")];
    let sw = (cw - gap * 2.0) / 3.0;
    for (idx, (val, lbl)) in scales.iter().enumerate() {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (sw + gap) + side_dx, y, sw, rh);
        let active = (app.ui_scale - *val).abs() < 0.05;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            let lw = measure_text(lbl, FontFace::PlexMonoRegular, (13.5 * dp).round());
            dl.draw_text(
                lbl,
                r.x + ((r.w - lw) * 0.5).round(),
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (13.5 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetScale(*val)));
        }
    }
    y += rh + 20.0 * dp;

    // 5. Language (`EN`, `DE`)
    dl.draw_text(
        &s.language_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let lw_btn = (cw - gap) * 0.5;
    for (idx, lang) in [Language::En, Language::De].iter().enumerate() {
        let side_dx = if idx == 0 { part_l } else { part_r };
        let r = Rect::new(x0 + idx as f32 * (lw_btn + gap) + side_dx, y, lw_btn, rh);
        let active = app.language == *lang;
        if ss_alpha > 0.01 && is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if active { pal.interactive } else { card_bg }, ss_alpha),
            );
            dl.draw_text(
                lang.label(),
                r.x + 16.0 * dp,
                r.y + 15.0 * dp,
                FontFace::PlexSansMedium,
                (14.0 * dp).round(),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_primary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(r, clip), UiAction::SetLanguage(*lang)));
        }
    }
    y += rh + 24.0 * dp;

    // 6. Universal AURA Runtime Controls (aurad status, Bootloop-Guard/Rollback, Localhost WebUI)
    dl.draw_text(
        &s.runtime_section.to_uppercase(),
        x0 + part_l,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 22.0 * dp;

    let rt = &app.runtime_state;
    let rt_pad = 14.0 * dp;

    // 6a. aurad Privileged Daemon status card
    let daemon_h = (74.0 * dp).round();
    let daemon_rect = Rect::new(x0 + part_l, y, cw, daemon_h);
    if ss_alpha > 0.01 && is_visible(daemon_rect, clip) {
        dl.fill_rect(daemon_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(
                daemon_rect.x,
                daemon_rect.y,
                (3.0 * dp).round(),
                daemon_rect.h,
            ),
            alpha_scale(
                if rt.daemon_connected {
                    pal.support_success
                } else {
                    pal.text_helper
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.daemon_label,
            daemon_rect.x + rt_pad,
            daemon_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let d_exp = app.tiles.is_expanded("sys_daemon");
        hits.push((
            clip_rect(daemon_rect, clip),
            UiAction::ToggleTileExpand("sys_daemon".into()),
        ));
        dl.draw_text(
            if d_exp { "▴" } else { "▾" },
            daemon_rect.x + daemon_rect.w - 22.0 * dp,
            daemon_rect.y + 40.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        let daemon_sub = if rt.aura_version.is_empty() {
            format!(
                "{} · {} · {}s",
                rt.daemon_socket, rt.backend_label, rt.daemon_uptime_secs
            )
        } else {
            format!(
                "{} · {} · {} · {}s",
                crate::format_aura_version(&rt.aura_version),
                rt.daemon_socket,
                rt.backend_label,
                rt.daemon_uptime_secs
            )
        };
        dl.draw_text(
            &truncate_to_width(
                &daemon_sub,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                daemon_rect.w - 130.0 * dp,
            ),
            daemon_rect.x + rt_pad,
            daemon_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let status_lbl = if rt.daemon_connected {
            format!("uid={} ONLINE", rt.daemon_uid.unwrap_or(0))
        } else {
            "OFFLINE".into()
        };
        let (tbg, tfg) = badge_colors(
            if rt.daemon_connected {
                BadgeTone::Success
            } else {
                BadgeTone::Neutral
            },
            pal,
        );
        draw_carbon_tag(
            dl,
            Rect::new(
                daemon_rect.x + daemon_rect.w - 108.0 * dp,
                daemon_rect.y + 12.0 * dp,
                94.0 * dp,
                (22.0 * dp).round(),
            ),
            &status_lbl,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
    }
    y += daemon_h + gap;

    // 6b. Bootloop-Guard & Rollback Snapshots card
    let bootloop_av = app.capability_availability(CapabilityId::EarlyBootloopGuard);
    let bootloop_badge = bootloop_av.badge();
    let bootloop_disabled = bootloop_badge.is_some();
    let bg_has_snap = rt.latest_snapshot_id.is_some();
    let bg_h = if bg_has_snap || bootloop_disabled {
        (118.0 * dp).round()
    } else {
        (74.0 * dp).round()
    };
    let bg_rect = Rect::new(x0 + part_r, y, cw, bg_h);
    if ss_alpha > 0.01 && is_visible(bg_rect, clip) {
        dl.fill_rect(
            bg_rect,
            alpha_scale(
                if bootloop_disabled {
                    pal.surface_disabled
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        if bootloop_disabled {
            dl.stroke_rect(
                bg_rect,
                (1.0 * dp).max(1.0),
                alpha_scale(pal.border_disabled, ss_alpha),
            );
        }
        dl.fill_rect(
            Rect::new(bg_rect.x, bg_rect.y, (3.0 * dp).round(), bg_rect.h),
            alpha_scale(
                if bootloop_disabled {
                    pal.text_disabled
                } else if rt.bootguard_safe_mode {
                    pal.support_warning
                } else {
                    pal.support_success
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.bootguard_label,
            bg_rect.x + rt_pad,
            bg_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(
                if bootloop_disabled {
                    pal.text_disabled
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
        );
        let snap_txt = if bootloop_disabled {
            bootloop_av
                .reason(app.language)
                .unwrap_or("Early-boot guard requires persistent root")
                .to_string()
        } else {
            match &rt.latest_snapshot_id {
                Some(id) => format!(
                    "Fails: {}/3 · {} snapshot(s) · Latest: {}",
                    rt.bootguard_fail_count, rt.snapshot_count, id
                ),
                None => format!(
                    "Fails: {}/3 · {} snapshot(s)",
                    rt.bootguard_fail_count, rt.snapshot_count
                ),
            }
        };
        dl.draw_text(
            &truncate_to_width(
                &snap_txt,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                bg_rect.w - 130.0 * dp,
            ),
            bg_rect.x + rt_pad,
            bg_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(
                if bootloop_disabled {
                    pal.text_disabled
                } else {
                    pal.text_secondary
                },
                ss_alpha,
            ),
        );
        let (guard_tag, tbg, tfg) = if let Some(b) = bootloop_badge {
            let (bg, fg) = capability_badge_colors(b, pal);
            (b.label(), bg, fg)
        } else if rt.bootguard_safe_mode {
            let (bg, fg) = badge_colors(BadgeTone::Warning, pal);
            ("SAFE MODE", bg, fg)
        } else {
            let (bg, fg) = badge_colors(BadgeTone::Success, pal);
            ("GUARD ARMED", bg, fg)
        };
        draw_carbon_tag(
            dl,
            Rect::new(
                bg_rect.x + bg_rect.w - 108.0 * dp,
                bg_rect.y + 12.0 * dp,
                94.0 * dp,
                (22.0 * dp).round(),
            ),
            guard_tag,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        if let Some(b) = bootloop_badge {
            draw_disabled_carbon_button(
                dl,
                Rect::new(
                    bg_rect.x + rt_pad,
                    bg_rect.y + 66.0 * dp,
                    (cw - rt_pad * 2.0).min(300.0 * dp),
                    (36.0 * dp).round(),
                ),
                "3-Fail Early-Boot / Cross-Slot Guard",
                b,
                CapabilityId::EarlyBootloopGuard,
                pal,
                dp,
                ss_alpha,
                clip,
                hits,
            );
        } else if let Some(snap_id) = &rt.latest_snapshot_id {
            let restore_btn = Rect::new(
                bg_rect.x + rt_pad,
                bg_rect.y + 66.0 * dp,
                (cw - rt_pad * 2.0).min(280.0 * dp),
                (40.0 * dp).round(),
            );
            draw_carbon_button(
                dl,
                app,
                restore_btn,
                s.rollback_restore,
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RequestConfirmSettingAction {
                    key: "aura.rollback.restore".into(),
                    title: s.bootguard_label.into(),
                    prompt: format!("Restore snapshot {snap_id} into /data/adb/modules/aura?"),
                },
            );
        }
    }
    y += bg_h + gap;

    // 6c. Optional Localhost WebUI (`127.0.0.1:<port>`, default OFF, 256-bit 0600 token)
    let webui_in_recovery = app.root_schema.context == ExecutionContext::CustomRecovery;
    let webui_h = if webui_in_recovery {
        (82.0 * dp).round()
    } else {
        (132.0 * dp).round()
    };
    let webui_rect = Rect::new(x0 + part_l, y, cw, webui_h);
    if ss_alpha > 0.01 && is_visible(webui_rect, clip) {
        dl.fill_rect(
            webui_rect,
            alpha_scale(
                if !webui_in_recovery && rt.webui_enabled {
                    pal.layer_selected
                } else {
                    card_bg
                },
                ss_alpha,
            ),
        );
        dl.fill_rect(
            Rect::new(webui_rect.x, webui_rect.y, (3.0 * dp).round(), webui_rect.h),
            alpha_scale(
                if webui_in_recovery {
                    pal.text_helper
                } else if rt.webui_enabled {
                    pal.interactive
                } else {
                    pal.text_helper
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.webui_label,
            webui_rect.x + rt_pad,
            webui_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(
                if webui_in_recovery {
                    pal.text_secondary
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
        );
        let bind_badge = format!("127.0.0.1:{}", rt.webui_port);
        let token_line = format!("{} · {}", bind_badge, rt.webui_token_preview);
        dl.draw_text(
            &truncate_to_width(
                &token_line,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                webui_rect.w - 150.0 * dp,
            ),
            webui_rect.x + rt_pad,
            webui_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );

        let tag_h = (22.0 * dp).round();
        if webui_in_recovery {
            let tag_w = (108.0 * dp).round();
            let (tbg, tfg) = badge_colors(BadgeTone::Warning, pal);
            draw_carbon_tag(
                dl,
                Rect::new(
                    webui_rect.x + webui_rect.w - tag_w - 14.0 * dp,
                    webui_rect.y + 12.0 * dp,
                    tag_w,
                    tag_h,
                ),
                s.bootmode_only_badge,
                alpha_scale(tbg, ss_alpha),
                alpha_scale(tfg, ss_alpha),
                dp,
            );
        } else {
            let state_w = (54.0 * dp).round();
            let state_rect = Rect::new(
                webui_rect.x + webui_rect.w - state_w - 14.0 * dp,
                webui_rect.y + 12.0 * dp,
                state_w,
                tag_h,
            );
            let (sbg, sfg) = badge_colors(
                if rt.webui_enabled {
                    BadgeTone::Success
                } else {
                    BadgeTone::Neutral
                },
                pal,
            );
            draw_carbon_tag(
                dl,
                state_rect,
                if rt.webui_enabled { "ON" } else { "OFF" },
                alpha_scale(sbg, ss_alpha),
                alpha_scale(sfg, ss_alpha),
                dp,
            );

            let bind_w = (104.0 * dp).round();
            let (bbg, bfg) = badge_colors(BadgeTone::Info, pal);
            draw_carbon_tag(
                dl,
                Rect::new(
                    state_rect.x - bind_w - 6.0 * dp,
                    webui_rect.y + 12.0 * dp,
                    bind_w,
                    tag_h,
                ),
                &bind_badge,
                alpha_scale(bbg, ss_alpha),
                alpha_scale(bfg, ss_alpha),
                dp,
            );

            let btn_gap = (8.0 * dp).round();
            let btn_w = ((cw - rt_pad * 2.0 - btn_gap) * 0.5).min(220.0 * dp);
            let btn_h = (40.0 * dp).round();
            let btn_y = webui_rect.y + 74.0 * dp;

            let toggle_btn = Rect::new(webui_rect.x + rt_pad, btn_y, btn_w, btn_h);
            let toggle_lbl = if rt.webui_enabled {
                "WebUI: ON"
            } else {
                "WebUI: OFF"
            };
            draw_carbon_button(
                dl,
                app,
                toggle_btn,
                toggle_lbl,
                CarbonIcon::Shield,
                alpha_scale(
                    if rt.webui_enabled {
                        pal.interactive
                    } else {
                        pal.button_secondary
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::ToggleWebUi,
            );

            let rotate_btn = Rect::new(toggle_btn.x + btn_w + btn_gap, btn_y, btn_w, btn_h);
            draw_carbon_button(
                dl,
                app,
                rotate_btn,
                s.webui_token_rotate,
                CarbonIcon::Rotate,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::RotateWebUiToken,
            );
        }
    }
    y += webui_h + 10.0 * dp;

    // 6b. Seamless & Zero-Trust Security Card (`aura.seamless.strict_mode` + Audit Log preview)
    let audit_count = rt.recent_audit_entries.len().min(3);
    let seamless_h = (126.0 * dp + (audit_count as f32) * 16.0 * dp).round();
    let seamless_rect = Rect::new(x0 + part_r, y, cw, seamless_h);
    if ss_alpha > 0.01 && is_visible(seamless_rect, clip) {
        let (st_bg, st_fg) = badge_colors(
            if app.seamless_policy.strict_mode {
                BadgeTone::Danger
            } else {
                BadgeTone::Success
            },
            pal,
        );
        dl.fill_rect(seamless_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(
                seamless_rect.x,
                seamless_rect.y,
                (3.0 * dp).round(),
                seamless_rect.h,
            ),
            alpha_scale(st_fg, ss_alpha),
        );
        dl.draw_text(
            s.seamless_section,
            seamless_rect.x + rt_pad,
            seamless_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        dl.draw_text(
            &truncate_to_width(
                s.strict_mode_desc,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                cw - 120.0 * dp,
            ),
            seamless_rect.x + rt_pad,
            seamless_rect.y + 36.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let tag_w = (76.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                seamless_rect.x + seamless_rect.w - tag_w - 14.0 * dp,
                seamless_rect.y + 12.0 * dp,
                tag_w,
                (22.0 * dp).round(),
            ),
            if app.seamless_policy.strict_mode {
                "STRICT"
            } else {
                "STANDARD"
            },
            alpha_scale(st_bg, ss_alpha),
            alpha_scale(st_fg, ss_alpha),
            dp,
        );
        let btn_w = (240.0 * dp).min(cw - rt_pad * 2.0);
        let btn_h = (36.0 * dp).round();
        let strict_rect = Rect::new(
            seamless_rect.x + rt_pad,
            seamless_rect.y + 62.0 * dp,
            btn_w,
            btn_h,
        );
        let strict_lbl = if app.seamless_policy.strict_mode {
            "Strict Mode: ON"
        } else {
            "Strict Mode: OFF"
        };
        if let CapabilityAvailability::Unavailable { badge, .. } =
            app.capability_availability(CapabilityId::SeamlessPathBRamRecovery)
        {
            draw_disabled_carbon_button(
                dl,
                strict_rect,
                strict_lbl,
                badge,
                CapabilityId::SeamlessPathBRamRecovery,
                pal,
                dp,
                ss_alpha,
                clip,
                hits,
            );
        } else {
            draw_carbon_button(
                dl,
                app,
                strict_rect,
                strict_lbl,
                CarbonIcon::Shield,
                alpha_scale(
                    if app.seamless_policy.strict_mode {
                        pal.button_danger
                    } else {
                        pal.button_secondary
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::ToggleStrictMode,
            );
        }
        let mut ay = seamless_rect.y + 106.0 * dp;
        for entry in rt.recent_audit_entries.iter().take(3) {
            let line = format!(
                "[{}] {} · {}",
                entry.outcome.to_uppercase(),
                entry.event,
                entry.detail
            );
            dl.draw_text(
                &truncate_to_width(
                    &line,
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    cw - rt_pad * 2.0,
                ),
                seamless_rect.x + rt_pad,
                ay,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            ay += 16.0 * dp;
        }
    }
    y += seamless_h + 12.0 * dp;

    // 6c-bis. ITTK Automation Live Panel (/data/adb/aura/automations.toml)
    let aui = &app.automation_ui;
    let auto_h = (114.0 * dp).round();
    let auto_rect = Rect::new(x0 + part_r, y, cw, auto_h);
    if ss_alpha > 0.01 && is_visible(auto_rect, clip) {
        dl.fill_rect(auto_rect, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(auto_rect, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(auto_rect.x, auto_rect.y, (3.0 * dp).round(), auto_rect.h),
            alpha_scale(pal.support_info, ss_alpha),
        );
        dl.draw_text(
            "ITTK Automation Rules",
            auto_rect.x + rt_pad,
            auto_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let a_line = if aui.last_reload_status.is_empty() {
            format!(
                "{} rule(s) cached (/data/adb/aura/automations.toml)",
                aui.rules_count
            )
        } else {
            aui.last_reload_status.clone()
        };
        dl.draw_text(
            &truncate_to_width(
                &a_line,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                cw - rt_pad * 2.0,
            ),
            auto_rect.x + rt_pad,
            auto_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(
                auto_rect.x + rt_pad,
                auto_rect.y + 64.0 * dp,
                (cw - rt_pad * 2.0).min(240.0 * dp),
                (34.0 * dp).round(),
            ),
            if app.language == Language::De {
                "Regeln neu laden"
            } else {
                "Reload Rules"
            },
            CarbonIcon::Rotate,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::AutomationReload,
        );
    }
    y += auto_h + 12.0 * dp;

    // 6d. Stealth-Trigger & Module-Free Runtime Card (Re-Randomize + Complete Uninstall)
    let stealth_h = (168.0 * dp).round();
    let stealth_rect = Rect::new(x0 + part_l, y, cw, stealth_h);
    if ss_alpha > 0.01 && is_visible(stealth_rect, clip) {
        dl.fill_rect(stealth_rect, alpha_scale(card_bg, ss_alpha));
        dl.fill_rect(
            Rect::new(
                stealth_rect.x,
                stealth_rect.y,
                (3.0 * dp).round(),
                stealth_rect.h,
            ),
            alpha_scale(pal.interactive, ss_alpha),
        );
        dl.draw_text(
            s.stealth_trigger_section,
            stealth_rect.x + rt_pad,
            stealth_rect.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (14.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let rt_tag = if rt.module_free_runtime {
            "/data/adb/aura"
        } else {
            "MODULE"
        };
        let (rbg, rfg) = badge_colors(BadgeTone::Info, pal);
        let rtag_w = (114.0 * dp).round();
        draw_carbon_tag(
            dl,
            Rect::new(
                stealth_rect.x + stealth_rect.w - rtag_w - 14.0 * dp,
                stealth_rect.y + 12.0 * dp,
                rtag_w,
                (22.0 * dp).round(),
            ),
            rt_tag,
            alpha_scale(rbg, ss_alpha),
            alpha_scale(rfg, ss_alpha),
            dp,
        );
        let pkg_str = rt.trigger_package.as_deref().unwrap_or("Not provisioned");
        let sock_str = rt
            .trigger_socket
            .as_deref()
            .map(|s_name| format!("@{s_name}"))
            .unwrap_or_else(|| "—".into());
        let lbl_str = rt.trigger_label.as_deref().unwrap_or("AURA");
        let info_line = format!("PKG {pkg_str} · SOCK {sock_str} · \"{lbl_str}\"");
        dl.draw_text(
            &truncate_to_width(
                &info_line,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                (cw - rt_pad * 2.0).max(120.0),
            ),
            stealth_rect.x + rt_pad,
            stealth_rect.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );

        let rerand_btn = Rect::new(
            stealth_rect.x + rt_pad,
            stealth_rect.y + 64.0 * dp,
            (cw - rt_pad * 2.0).max(140.0),
            (40.0 * dp).round(),
        );
        draw_carbon_button(
            dl,
            app,
            rerand_btn,
            s.stealth_rerandomize_btn,
            CarbonIcon::Rotate,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ReRandomizeTrigger,
        );

        let uninst_btn = Rect::new(
            stealth_rect.x + rt_pad,
            stealth_rect.y + 114.0 * dp,
            (cw - rt_pad * 2.0).max(140.0),
            (40.0 * dp).round(),
        );
        draw_carbon_button(
            dl,
            app,
            uninst_btn,
            s.uninstall_aura_btn,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::RequestConfirmSettingAction {
                key: "aura.uninstall.complete".into(),
                title: s.uninstall_aura_confirm_title.into(),
                prompt: s.uninstall_aura_confirm_prompt.into(),
            },
        );
    }
    y += stealth_h + 24.0 * dp;

    // Temp-Root power controls (Soft-Reboot primary, Cold-Reboot warning) — hidden in normal mode
    y = render_temp_root_power_controls(dl, app, pal, x0, y, cw, card_bg, dp, clip, ss_alpha, hits);

    // 7. Bottom Action Row: Replay Playful IBM Splash + IBM Carbon Danger Exit
    let act_gap = (8.0 * dp).round();
    let act_w = ((cw - act_gap) * 0.5).min(260.0 * dp);
    let replay_rect = Rect::new(x0 + part_l, y, act_w, (48.0 * dp).round());
    let exit_rect = Rect::new(x0 + act_w + act_gap + part_r, y, act_w, (48.0 * dp).round());
    if ss_alpha > 0.01 {
        draw_carbon_button(
            dl,
            app,
            replay_rect,
            s.replay_splash,
            CarbonIcon::ArrowRight,
            alpha_scale(pal.button_secondary, ss_alpha),
            alpha_scale(pal.layer_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::ReplaySplash,
        );
        draw_carbon_button(
            dl,
            app,
            exit_rect,
            s.exit_aura,
            CarbonIcon::Exit,
            alpha_scale(pal.button_danger, ss_alpha),
            alpha_scale(ibm::RED_50, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::RequestExit,
        );
    }
    y += exit_rect.h + 24.0 * dp;

    (y + scroll_y) - vp.y
}

fn capability_badge_colors(badge: CapabilityReasonBadge, pal: Palette) -> (Rgba, Rgba) {
    match badge {
        CapabilityReasonBadge::LockedBl => {
            (pal.support_warning.with_alpha(44), pal.support_warning)
        }
        CapabilityReasonBadge::TempRoot => (pal.support_error.with_alpha(40), pal.support_error),
        CapabilityReasonBadge::KsuThrone => (pal.tag_blue_bg, pal.tag_blue_fg),
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_page_header_limited(
    dl: &mut DisplayList,
    app: &AuraApp,
    tab: NavTab,
    x: f32,
    y: f32,
    w: f32,
    eyebrow: &str,
    title: &str,
    subtitle: &str,
    pal: Palette,
    dp: f32,
    alpha: f32,
) -> f32 {
    let caps = app.session_capabilities();
    let limited = route_is_limited(&caps, tab);
    let next_y = draw_page_header(dl, x, y, w, eyebrow, title, subtitle, pal, dp, alpha);
    if limited && alpha > 0.01 {
        let lbl = app.strings().limited_route_badge;
        let tw = (measure_text(lbl, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 14.0 * dp)
            .max(64.0 * dp);
        let th = (20.0 * dp).round();
        let (bg, fg) = badge_colors(BadgeTone::Warning, pal);
        draw_carbon_tag(
            dl,
            Rect::new(x + w - tw, y + 18.0 * dp, tw, th),
            lbl,
            alpha_scale(bg, alpha),
            alpha_scale(fg, alpha),
            dp,
        );
    }
    next_y
}

#[allow(clippy::too_many_arguments)]
fn draw_capability_notice_banner(
    dl: &mut DisplayList,
    app: &AuraApp,
    x: f32,
    y: f32,
    w: f32,
    pal: Palette,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
    alpha: f32,
) -> f32 {
    let Some((badge, reason)) = &app.capability_notice else {
        return y;
    };
    if alpha <= 0.01 {
        return y;
    }
    let msg = format!("[{}] {reason}", badge.label());
    let (_, fg) = capability_badge_colors(*badge, pal);
    let next_y = draw_inline_notice(
        dl,
        x,
        y,
        w,
        &msg,
        alpha_scale(fg, alpha),
        pal,
        alpha_scale(card_bg, alpha),
        dp,
        clip,
    );
    next_y + 10.0 * dp
}

#[allow(clippy::too_many_arguments)]
fn draw_disabled_carbon_button(
    dl: &mut DisplayList,
    rect: Rect,
    label: &str,
    badge: CapabilityReasonBadge,
    capability: CapabilityId,
    pal: Palette,
    dp: f32,
    alpha: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) {
    if !is_visible(rect, clip) {
        return;
    }
    dl.fill_rect(rect, alpha_scale(pal.surface_disabled, alpha));
    dl.stroke_rect(
        rect,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_disabled, alpha),
    );
    let tag_lbl = badge.label();
    let tag_w = (measure_text(tag_lbl, FontFace::PlexMonoRegular, (9.0 * dp).round()) + 12.0 * dp)
        .min((rect.w * 0.48).max(52.0 * dp));
    let tag_h = (rect.h - 10.0 * dp).clamp(16.0 * dp, 20.0 * dp);
    let (tbg, tfg) = capability_badge_colors(badge, pal);
    let max_lw = (rect.w - tag_w - 26.0 * dp).max(24.0);
    let lsz = (11.5 * dp).round();
    let fit = truncate_to_width(label, FontFace::PlexSansRegular, lsz, max_lw);
    dl.draw_text(
        &fit,
        rect.x + 10.0 * dp,
        rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexSansRegular,
        lsz,
        alpha_scale(pal.text_disabled, alpha),
    );
    draw_carbon_tag(
        dl,
        Rect::new(
            rect.x + rect.w - tag_w - 6.0 * dp,
            rect.y + ((rect.h - tag_h) * 0.5).round(),
            tag_w,
            tag_h,
        ),
        tag_lbl,
        alpha_scale(tbg, alpha),
        alpha_scale(tfg, alpha),
        dp,
    );
    hits.push((
        clip_rect(rect, clip),
        UiAction::DisabledCapabilityTap {
            capability,
            control_label: label.to_string(),
        },
    ));
}

#[allow(clippy::too_many_arguments)]
fn draw_page_header(
    dl: &mut DisplayList,
    x: f32,
    mut y: f32,
    w: f32,
    eyebrow: &str,
    title: &str,
    subtitle: &str,
    pal: Palette,
    dp: f32,
    alpha: f32,
) -> f32 {
    dl.draw_text(
        &truncate_to_width(eyebrow, FontFace::PlexMonoRegular, (11.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        alpha_scale(pal.link_primary, alpha),
    );
    y += 18.0 * dp;

    dl.draw_text(
        &truncate_to_width(title, FontFace::PlexSansLight, (28.0 * dp).round(), w),
        x,
        y,
        FontFace::PlexSansLight,
        (28.0 * dp).round(),
        alpha_scale(pal.text_primary, alpha),
    );
    y += 38.0 * dp;

    y = draw_text_wrapped_dl(
        dl,
        subtitle,
        x,
        y,
        w,
        FontFace::PlexSansRegular,
        (13.0 * dp).round(),
        alpha_scale(pal.text_secondary, alpha),
        Some(2),
    );
    y += 10.0 * dp;

    dl.fill_rect(
        Rect::new(x, y, w * alpha, (1.0 * dp).max(1.0)),
        alpha_scale(pal.border_subtle, alpha),
    );
    y + 16.0 * dp
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_text_wrapped_dl(
    dl: &mut DisplayList,
    text: &str,
    x: f32,
    mut top_y: f32,
    max_width: f32,
    face: FontFace,
    px_size: f32,
    color: Rgba,
    max_lines: Option<usize>,
) -> f32 {
    let lh = line_height(px_size);
    for line in wrap_lines(text, max_width, face, px_size, max_lines) {
        dl.draw_text(&line, x, top_y, face, px_size, color);
        top_y += lh;
    }
    top_y
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_inline_notice(
    dl: &mut DisplayList,
    x: f32,
    y: f32,
    w: f32,
    message: &str,
    support_color: Rgba,
    pal: Palette,
    card_bg: Rgba,
    dp: f32,
    clip: (f32, f32),
) -> f32 {
    let h = (52.0 * dp).round();
    let r = Rect::new(x, y, w, h);
    if is_visible(r, clip) {
        dl.fill_rect(r, card_bg);
        dl.fill_rect(Rect::new(r.x, r.y, (3.0 * dp).round(), r.h), support_color);
        draw_text_wrapped_dl(
            dl,
            message,
            r.x + 14.0 * dp,
            r.y + 10.0 * dp,
            r.w - 28.0 * dp,
            FontFace::PlexSansRegular,
            (12.5 * dp).round(),
            pal.text_primary,
            Some(2),
        );
    }
    y + h
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_carbon_button(
    dl: &mut DisplayList,
    app: &AuraApp,
    rect: Rect,
    label: &str,
    icon: CarbonIcon,
    bg: Rgba,
    pressed_bg: Rgba,
    fg: Rgba,
    dp: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
    action: UiAction,
) {
    if !is_visible(rect, clip) {
        return;
    }
    let is_pressed = app.pressed_action.as_ref() == Some(&action);
    dl.fill_rect(rect, if is_pressed { pressed_bg } else { bg });
    let lsz = (13.5 * dp).round();
    let isz = (18.0 * dp).round();
    let max_lw = (rect.w - 42.0 * dp).max(32.0);
    let fit = truncate_to_width(label, FontFace::PlexSansRegular, lsz, max_lw);
    dl.draw_text(
        &fit,
        rect.x + 14.0 * dp,
        rect.y + ((rect.h - lsz * 1.25) * 0.5).round(),
        FontFace::PlexSansRegular,
        lsz,
        fg,
    );
    draw_icon(
        dl,
        icon,
        rect.x + rect.w - isz - 12.0 * dp,
        rect.y + ((rect.h - isz) * 0.5).round(),
        isz,
        fg,
    );
    hits.push((clip_rect(rect, clip), action));
}

pub(crate) fn draw_carbon_tag(
    dl: &mut DisplayList,
    rect: Rect,
    label: &str,
    bg: Rgba,
    fg: Rgba,
    dp: f32,
) {
    dl.fill_rect(rect, bg);
    let sz = (10.5 * dp).round();
    let tw = measure_text(label, FontFace::PlexMonoRegular, sz);
    dl.draw_text(
        label,
        rect.x + ((rect.w - tw) * 0.5).max(4.0),
        rect.y + ((rect.h - sz * 1.25) * 0.5).round(),
        FontFace::PlexMonoRegular,
        sz,
        fg,
    );
}

pub(crate) fn is_visible(r: Rect, clip: (f32, f32)) -> bool {
    r.y + r.h > clip.0 && r.y < clip.1
}

pub(crate) fn clip_rect(r: Rect, clip: (f32, f32)) -> Rect {
    let y0 = r.y.max(clip.0);
    let y1 = (r.y + r.h).min(clip.1);
    Rect::new(r.x, y0, r.w, (y1 - y0).max(0.0))
}

/// Cancelable 3-step IBM Carbon First-Run Onboarding modal overlay.
fn render_onboarding_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let t = app.onboarding.anim.value().clamp(0.0, 1.0);
    if t <= 0.01 {
        return;
    }
    let m = app.metrics;
    let dp = m.dp;
    let full = Rect::new(0.0, 0.0, m.width as f32, m.height as f32);
    hits.clear();
    dl.fill_rect(full, alpha_scale(ibm::GRAY_100, 0.78 * t));

    let mw = (m.width as f32 - 32.0 * dp).clamp(280.0 * dp, 560.0 * dp);
    let mh = (468.0 * dp).min(m.height as f32 - 48.0 * dp);
    let mx = ((m.width as f32 - mw) * 0.5).round();
    let my = ((m.height as f32 - mh) * 0.5 + (1.0 - t) * 18.0 * dp).round();
    let card = Rect::new(mx, my, mw, mh);

    dl.fill_rect(card, alpha_scale(pal.layer_01, t));
    dl.stroke_rect(card, (1.0 * dp).max(1.0), alpha_scale(pal.border_strong, t));
    dl.fill_rect(
        Rect::new(card.x, card.y, card.w, (3.0 * dp).round()),
        alpha_scale(pal.interactive, t),
    );

    let pad = (18.0 * dp).round();
    let inner_w = card.w - pad * 2.0;
    let mut y = card.y + pad;
    let de = app.language == Language::De;

    dl.draw_text(
        if de {
            "AURA FIRST-RUN SETUP"
        } else {
            "AURA FIRST-RUN ONBOARDING"
        },
        card.x + pad,
        y,
        FontFace::PlexMonoRegular,
        (10.5 * dp).round(),
        alpha_scale(pal.link_primary, t),
    );
    y += 18.0 * dp;

    let step = app.onboarding.step;
    let title = match (step, de) {
        (OnboardingStep::LanguageAndTheme, false) => "1. Language & IBM Carbon Theme",
        (OnboardingStep::LanguageAndTheme, true) => "1. Sprache & IBM Carbon Theme",
        (OnboardingStep::HardwarePreflight, false) => "2. Live Hardware Pre-Flight",
        (OnboardingStep::HardwarePreflight, true) => "2. Live-Hardware Pre-Flight",
        (OnboardingStep::WorkspaceProfile, false) => "3. Choose Workspace Profile",
        (OnboardingStep::WorkspaceProfile, true) => "3. Workspace-Profil wählen",
    };
    dl.draw_text(
        &truncate_to_width(
            title,
            FontFace::PlexSansMedium,
            (18.0 * dp).round(),
            inner_w,
        ),
        card.x + pad,
        y,
        FontFace::PlexSansMedium,
        (18.0 * dp).round(),
        alpha_scale(pal.text_primary, t),
    );
    y += 30.0 * dp;

    // 3-segment progress bar
    let gap = (4.0 * dp).round();
    let seg_w = (inner_w - gap * 2.0) / 3.0;
    for i in 0..3 {
        let active = i <= step.index();
        dl.fill_rect(
            Rect::new(
                card.x + pad + i as f32 * (seg_w + gap),
                y,
                seg_w,
                (4.0 * dp).round(),
            ),
            alpha_scale(
                if active {
                    pal.interactive
                } else {
                    pal.border_subtle
                },
                t,
            ),
        );
    }
    y += 20.0 * dp;

    match step {
        OnboardingStep::LanguageAndTheme => {
            dl.draw_text(
                if de { "SPRACHE" } else { "LANGUAGE" },
                card.x + pad,
                y,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, t),
            );
            y += 18.0 * dp;
            let lw = (inner_w - gap) * 0.5;
            for (idx, lang) in [Language::En, Language::De].iter().enumerate() {
                let r = Rect::new(
                    card.x + pad + idx as f32 * (lw + gap),
                    y,
                    lw,
                    (42.0 * dp).round(),
                );
                let active = app.language == *lang;
                dl.fill_rect(
                    r,
                    alpha_scale(
                        if active {
                            pal.interactive
                        } else {
                            pal.layer_02
                        },
                        t,
                    ),
                );
                let txt = lang.label();
                let tw = measure_text(txt, FontFace::PlexSansMedium, (13.0 * dp).round());
                dl.draw_text(
                    txt,
                    r.x + ((r.w - tw) * 0.5).round(),
                    r.y + 12.0 * dp,
                    FontFace::PlexSansMedium,
                    (13.0 * dp).round(),
                    alpha_scale(
                        if active {
                            pal.text_on_color
                        } else {
                            pal.text_primary
                        },
                        t,
                    ),
                );
                hits.push((r, UiAction::SetLanguage(*lang)));
            }
            y += 58.0 * dp;

            dl.draw_text(
                "IBM CARBON V11 THEME",
                card.x + pad,
                y,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                alpha_scale(pal.text_helper, t),
            );
            y += 18.0 * dp;
            let tw = (inner_w - gap) * 0.5;
            let th = (54.0 * dp).round();
            for (idx, theme) in ThemeId::ALL.iter().enumerate() {
                let r = Rect::new(
                    card.x + pad + (idx % 2) as f32 * (tw + gap),
                    y + (idx / 2) as f32 * (th + gap),
                    tw,
                    th,
                );
                let active = app.theme == *theme;
                let tp = theme.palette();
                dl.fill_rect(r, alpha_scale(pal.layer_02, t));
                if active {
                    dl.fill_rect(
                        Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                        alpha_scale(pal.interactive, t),
                    );
                }
                dl.fill_rect(
                    Rect::new(r.x + 10.0 * dp, r.y + 14.0 * dp, 14.0 * dp, 14.0 * dp),
                    alpha_scale(tp.background, t),
                );
                dl.draw_text(
                    theme.label(),
                    r.x + 32.0 * dp,
                    r.y + 14.0 * dp,
                    FontFace::PlexSansMedium,
                    (13.0 * dp).round(),
                    alpha_scale(pal.text_primary, t),
                );
                dl.draw_text(
                    theme.code(),
                    r.x + 32.0 * dp,
                    r.y + 32.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_helper, t),
                );
                hits.push((r, UiAction::SetTheme(*theme)));
            }
        }
        OnboardingStep::HardwarePreflight => {
            let caps = &app.root_schema.capabilities;
            let rows = [
                ("ROOT BACKEND", caps.display_root_method().to_string()),
                (
                    "ACTIVE A/B SLOT",
                    app.telemetry
                        .active_slot
                        .trim_start_matches('_')
                        .to_uppercase(),
                ),
                (
                    "GKI / KMI",
                    caps.kmi_string
                        .clone()
                        .unwrap_or_else(|| "Unknown / Non-GKI".into()),
                ),
                (
                    "DISPLAY / RATE",
                    format!("{}x{} · {} Hz", m.width, m.height, app.telemetry.refresh_hz),
                ),
            ];
            for (k, v) in rows {
                let r = Rect::new(card.x + pad, y, inner_w, (52.0 * dp).round());
                dl.fill_rect(r, alpha_scale(pal.layer_02, t));
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).max(2.0), r.h),
                    alpha_scale(pal.support_success, t),
                );
                dl.draw_text(
                    k,
                    r.x + 14.0 * dp,
                    r.y + 9.0 * dp,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    alpha_scale(pal.text_helper, t),
                );
                dl.draw_text(
                    &truncate_to_width(
                        &v,
                        FontFace::PlexSansMedium,
                        (14.0 * dp).round(),
                        r.w - 28.0 * dp,
                    ),
                    r.x + 14.0 * dp,
                    r.y + 26.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(pal.text_primary, t),
                );
                y += (58.0 * dp).round();
            }
        }
        OnboardingStep::WorkspaceProfile => {
            for prof in WorkspaceProfile::ALL {
                let r = Rect::new(card.x + pad, y, inner_w, (72.0 * dp).round());
                let active = app.onboarding.profile == prof;
                dl.fill_rect(
                    r,
                    alpha_scale(
                        if active {
                            pal.layer_selected
                        } else {
                            pal.layer_02
                        },
                        t,
                    ),
                );
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).max(2.0), r.h),
                    alpha_scale(
                        if active {
                            pal.interactive
                        } else {
                            pal.border_strong
                        },
                        t,
                    ),
                );
                dl.draw_text(
                    prof.label(app.language),
                    r.x + 14.0 * dp,
                    r.y + 12.0 * dp,
                    FontFace::PlexSansMedium,
                    (14.0 * dp).round(),
                    alpha_scale(pal.text_primary, t),
                );
                let desc_lines = wrap_lines(
                    prof.description(app.language),
                    (11.5 * dp).round(),
                    FontFace::PlexSansRegular,
                    r.w - 28.0 * dp,
                    Some(2),
                );
                if let Some(first) = desc_lines.first() {
                    dl.draw_text(
                        first,
                        r.x + 14.0 * dp,
                        r.y + 34.0 * dp,
                        FontFace::PlexSansRegular,
                        (11.5 * dp).round(),
                        alpha_scale(pal.text_secondary, t),
                    );
                }
                if let Some(second) = desc_lines.get(1) {
                    dl.draw_text(
                        second,
                        r.x + 14.0 * dp,
                        r.y + 49.0 * dp,
                        FontFace::PlexSansRegular,
                        (11.5 * dp).round(),
                        alpha_scale(pal.text_secondary, t),
                    );
                }
                hits.push((r, UiAction::SetWorkspaceProfile(prof)));
                y += (78.0 * dp).round();
            }
        }
    }

    // Footer buttons (`Skip` | `Back` | `Next / Start AURA`)
    let bh = (46.0 * dp).round();
    let by = card.y + card.h - bh - pad;
    let skip_w = (92.0 * dp).round();
    let skip_r = Rect::new(card.x + pad, by, skip_w, bh);
    dl.fill_rect(skip_r, alpha_scale(pal.layer_02, t));
    dl.draw_text(
        if de { "Überspringen" } else { "Skip" },
        skip_r.x + 12.0 * dp,
        skip_r.y + 14.0 * dp,
        FontFace::PlexSansRegular,
        (12.5 * dp).round(),
        alpha_scale(pal.text_secondary, t),
    );
    hits.push((skip_r, UiAction::OnboardingSkip));

    let next_w = (140.0 * dp).round();
    let next_r = Rect::new(card.x + card.w - pad - next_w, by, next_w, bh);
    dl.fill_rect(next_r, alpha_scale(pal.interactive, t));
    let is_last = step == OnboardingStep::WorkspaceProfile;
    let next_lbl = match (is_last, de) {
        (false, false) => "Next ->",
        (false, true) => "Weiter ->",
        (true, false) => "Start AURA ->",
        (true, true) => "AURA starten ->",
    };
    let nw = measure_text(next_lbl, FontFace::PlexSansMedium, (13.0 * dp).round());
    dl.draw_text(
        next_lbl,
        next_r.x + ((next_r.w - nw) * 0.5).round(),
        next_r.y + 14.0 * dp,
        FontFace::PlexSansMedium,
        (13.0 * dp).round(),
        alpha_scale(pal.text_on_color, t),
    );
    hits.push((
        next_r,
        if is_last {
            UiAction::OnboardingFinish
        } else {
            UiAction::OnboardingNext
        },
    ));

    if step != OnboardingStep::LanguageAndTheme {
        let back_w = (82.0 * dp).round();
        let back_r = Rect::new(next_r.x - back_w - gap, by, back_w, bh);
        dl.fill_rect(back_r, alpha_scale(pal.button_secondary, t));
        let blbl = if de { "Zurück" } else { "Back" };
        let bw = measure_text(blbl, FontFace::PlexSansRegular, (12.5 * dp).round());
        dl.draw_text(
            blbl,
            back_r.x + ((back_r.w - bw) * 0.5).round(),
            back_r.y + 14.0 * dp,
            FontFace::PlexSansRegular,
            (12.5 * dp).round(),
            alpha_scale(pal.text_on_color, t),
        );
        hits.push((back_r, UiAction::OnboardingBack));
    }
}

/// Global IBM Carbon Command Palette (`⌘K`) overlay with 1-tap quick chips and fuzzy matches.
fn render_command_palette_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let t = app.command_palette.anim.value().clamp(0.0, 1.0);
    if t <= 0.01 {
        return;
    }
    let m = app.metrics;
    let dp = m.dp;
    let full = Rect::new(0.0, 0.0, m.width as f32, m.height as f32);
    hits.clear();
    dl.fill_rect(full, alpha_scale(ibm::GRAY_100, 0.72 * t));
    hits.push((full, UiAction::CloseCommandPalette));

    let pw = (m.width as f32 - 32.0 * dp).clamp(290.0 * dp, 600.0 * dp);
    let px = ((m.width as f32 - pw) * 0.5).round();
    let py = (m.top_bar.y + m.top_bar.h + 24.0 * dp).round();

    let results = search_commands(app, &app.command_palette.query);
    let visible = results.iter().take(7).collect::<Vec<_>>();
    let row_h = (50.0 * dp).round();
    let search_h = (48.0 * dp).round();
    let chips_h = (36.0 * dp).round();
    let ph = (search_h + chips_h + 12.0 * dp + visible.len().max(1) as f32 * row_h + 12.0 * dp)
        .min(m.height as f32 - py - 24.0 * dp);
    let panel = Rect::new(px, py, pw, ph);

    dl.fill_rect(panel, alpha_scale(pal.layer_01, t));
    dl.stroke_rect(
        panel,
        (1.0 * dp).max(1.0),
        alpha_scale(pal.border_strong, t),
    );
    dl.fill_rect(
        Rect::new(panel.x, panel.y, panel.w, (3.0 * dp).round()),
        alpha_scale(pal.interactive, t),
    );
    // Block scrim close inside the panel bounds
    hits.push((
        panel,
        UiAction::PaletteSetQuery(app.command_palette.query.clone()),
    ));

    // Search input display bar
    let search_r = Rect::new(panel.x, panel.y + 3.0 * dp, panel.w, search_h);
    dl.fill_rect(search_r, alpha_scale(pal.background, t));
    dl.fill_rect(
        Rect::new(
            search_r.x,
            search_r.y + search_r.h - (1.0 * dp).max(1.0),
            search_r.w,
            (1.0 * dp).max(1.0),
        ),
        alpha_scale(pal.interactive, t),
    );
    let q_empty = app.command_palette.query.is_empty();
    let q_text = if q_empty {
        if app.language == Language::De {
            "Suche: bypass, slot b, ghost, desk, ro2rw..."
        } else {
            "Type command: bypass, slot b, ghost, desk, ro2rw..."
        }
        .to_string()
    } else {
        format!("{}_", app.command_palette.query)
    };
    dl.draw_text(
        &truncate_to_width(
            &q_text,
            FontFace::PlexMonoRegular,
            (13.0 * dp).round(),
            search_r.w - 88.0 * dp,
        ),
        search_r.x + 14.0 * dp,
        search_r.y + 15.0 * dp,
        FontFace::PlexMonoRegular,
        (13.0 * dp).round(),
        alpha_scale(
            if q_empty {
                pal.text_helper
            } else {
                pal.text_primary
            },
            t,
        ),
    );
    let close_r = Rect::new(
        search_r.x + search_r.w - 58.0 * dp,
        search_r.y + 8.0 * dp,
        46.0 * dp,
        30.0 * dp,
    );
    dl.fill_rect(close_r, alpha_scale(pal.layer_02, t));
    dl.draw_text(
        "ESC",
        close_r.x + 11.0 * dp,
        close_r.y + 8.0 * dp,
        FontFace::PlexMonoRegular,
        (10.5 * dp).round(),
        alpha_scale(pal.text_secondary, t),
    );
    hits.push((
        Rect::new(
            search_r.x,
            search_r.y,
            (search_r.w - 64.0 * dp).max(40.0),
            search_r.h,
        ),
        UiAction::PaletteOpenOsk,
    ));
    hits.push((close_r, UiAction::CloseCommandPalette));

    // Quick-filter 1-tap chips
    let mut cx = panel.x + 10.0 * dp;
    let cy = search_r.y + search_r.h + 7.0 * dp;
    let ch = (24.0 * dp).round();
    for chip in QUICK_FILTER_CHIPS {
        let cw = (measure_text(chip, FontFace::PlexMonoRegular, (10.0 * dp).round()) + 14.0 * dp)
            .round();
        if cx + cw > panel.x + panel.w - 10.0 * dp {
            break;
        }
        let cr = Rect::new(cx, cy, cw, ch);
        let active = app.command_palette.query.eq_ignore_ascii_case(chip);
        dl.fill_rect(
            cr,
            alpha_scale(
                if active {
                    pal.interactive
                } else {
                    pal.layer_02
                },
                t,
            ),
        );
        dl.draw_text(
            chip,
            cr.x + 7.0 * dp,
            cr.y + 6.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(
                if active {
                    pal.text_on_color
                } else {
                    pal.text_secondary
                },
                t,
            ),
        );
        hits.push((cr, UiAction::PaletteSetQuery(chip.to_string())));
        cx += cw + 6.0 * dp;
    }

    // Ranked fuzzy results
    let mut ry = cy + ch + 9.0 * dp;
    if visible.is_empty() {
        dl.draw_text(
            "No matching commands or routes.",
            panel.x + 14.0 * dp,
            ry + 16.0 * dp,
            FontFace::PlexSansRegular,
            (13.0 * dp).round(),
            alpha_scale(pal.text_helper, t),
        );
        return;
    }

    let sel_idx = app
        .command_palette
        .selected_index
        .min(visible.len().saturating_sub(1));
    for (idx, item) in visible.iter().enumerate() {
        if ry + row_h > panel.y + panel.h - 4.0 * dp {
            break;
        }
        let rr = Rect::new(panel.x, ry, panel.w, row_h);
        let is_sel = idx == sel_idx;
        if is_sel {
            dl.fill_rect(rr, alpha_scale(pal.layer_selected, t));
            dl.fill_rect(
                Rect::new(rr.x, rr.y, (3.0 * dp).max(2.0), rr.h),
                alpha_scale(pal.interactive, t),
            );
        }
        dl.fill_rect(
            Rect::new(
                rr.x,
                rr.y + rr.h - (1.0 * dp).max(1.0),
                rr.w,
                (1.0 * dp).max(1.0),
            ),
            alpha_scale(pal.border_subtle, t),
        );
        let bw = (measure_text(item.category, FontFace::PlexMonoRegular, (9.5 * dp).round())
            + 12.0 * dp)
            .round();
        draw_carbon_tag(
            dl,
            Rect::new(
                rr.x + rr.w - bw - 12.0 * dp,
                rr.y + 14.0 * dp,
                bw,
                (20.0 * dp).round(),
            ),
            item.category,
            alpha_scale(pal.layer_02, t),
            alpha_scale(pal.text_secondary, t),
            dp,
        );
        let tw = (rr.w - bw - 40.0 * dp).max(80.0);
        dl.draw_text(
            &truncate_to_width(
                &item.title,
                FontFace::PlexSansMedium,
                (13.0 * dp).round(),
                tw,
            ),
            rr.x + 14.0 * dp,
            rr.y + 8.0 * dp,
            FontFace::PlexSansMedium,
            (13.0 * dp).round(),
            alpha_scale(pal.text_primary, t),
        );
        dl.draw_text(
            &truncate_to_width(
                &item.subtitle,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                tw,
            ),
            rr.x + 14.0 * dp,
            rr.y + 28.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_helper, t),
        );
        hits.push((rr, UiAction::PaletteExecute(item.action.clone())));
        ry += row_h;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_recovery_wifi_card(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    mut y: f32,
    cw: f32,
    dp: f32,
    ss_alpha: f32,
    clip: (f32, f32),
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    use crate::wifi_ui::{WifiSecurityUi, WifiUiStatus};
    let de = app.language == Language::De;
    let st = &app.wifi_ui;
    let hdr_lbl = if de {
        "RECOVERY-NETZWERK & WLAN"
    } else {
        "RECOVERY NETWORK & WI-FI"
    };
    dl.draw_text(
        hdr_lbl,
        x0,
        y,
        FontFace::PlexMonoRegular,
        (11.5 * dp).round(),
        alpha_scale(pal.text_helper, ss_alpha),
    );
    y += 20.0 * dp;

    let card_bg = card_surface(pal, app);
    let hdr_h = (56.0 * dp).round();
    let hr = Rect::new(x0, y, cw, hdr_h);
    if is_visible(hr, clip) {
        dl.fill_rect(hr, alpha_scale(card_bg, ss_alpha));
        let accent = match st.status {
            WifiUiStatus::Connected | WifiUiStatus::UsbTethering => pal.support_success,
            WifiUiStatus::Error => ibm::RED_60,
            WifiUiStatus::Offline => pal.support_warning,
            _ => pal.support_info,
        };
        dl.fill_rect(
            Rect::new(hr.x, hr.y, (3.0 * dp).round(), hr.h),
            alpha_scale(accent, ss_alpha),
        );
        let tag_w = (96.0 * dp).round();
        let tag_h = (22.0 * dp).round();
        let (tbg, tfg) = match st.status {
            WifiUiStatus::Connected | WifiUiStatus::UsbTethering => {
                (pal.tag_green_bg, pal.tag_green_fg)
            }
            WifiUiStatus::Error => (ibm::RED_60, ibm::WHITE),
            _ => (pal.tag_blue_bg, pal.tag_blue_fg),
        };
        draw_carbon_tag(
            dl,
            Rect::new(
                hr.x + hr.w - tag_w - 14.0 * dp,
                hr.y + ((hr.h - tag_h) * 0.5).round(),
                tag_w,
                tag_h,
            ),
            st.status.tag(),
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        dl.draw_text(
            if de { "STATUS" } else { "LINK STATUS" },
            hr.x + 14.0 * dp,
            hr.y + 10.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_helper, ss_alpha),
        );
        dl.draw_text(
            &truncate_to_width(
                &st.status_line(app.language),
                FontFace::PlexSansRegular,
                (12.5 * dp).round(),
                (hr.w - tag_w - 36.0 * dp).max(80.0),
            ),
            hr.x + 14.0 * dp,
            hr.y + 28.0 * dp,
            FontFace::PlexSansRegular,
            (12.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        dl.fill_rect(
            Rect::new(
                hr.x,
                hr.y + hr.h - (1.0 * dp).max(1.0),
                hr.w,
                (1.0 * dp).max(1.0),
            ),
            alpha_scale(pal.border_subtle, ss_alpha),
        );
    }
    y += hdr_h + 6.0 * dp;

    let btn_gap = (8.0 * dp).round();
    let half_w = (cw - btn_gap) * 0.5;
    let btn_h = (42.0 * dp).round();
    draw_carbon_button(
        dl,
        app,
        Rect::new(x0, y, half_w, btn_h),
        if de { "WLAN suchen" } else { "Scan Wi-Fi" },
        CarbonIcon::Rotate,
        alpha_scale(pal.interactive, ss_alpha),
        alpha_scale(pal.interactive_hover, ss_alpha),
        alpha_scale(pal.text_on_color, ss_alpha),
        dp,
        clip,
        hits,
        UiAction::WifiScan,
    );
    draw_carbon_button(
        dl,
        app,
        Rect::new(x0 + half_w + btn_gap, y, half_w, btn_h),
        if de {
            "Offline fortfahren"
        } else {
            "Continue Offline"
        },
        CarbonIcon::ArrowRight,
        alpha_scale(
            if st.offline_selected {
                pal.layer_selected
            } else {
                pal.button_secondary
            },
            ss_alpha,
        ),
        alpha_scale(pal.layer_hover, ss_alpha),
        alpha_scale(
            if st.offline_selected {
                pal.text_primary
            } else {
                pal.text_on_color
            },
            ss_alpha,
        ),
        dp,
        clip,
        hits,
        UiAction::WifiContinueOffline,
    );
    y += btn_h + 8.0 * dp;

    let row_h = (44.0 * dp).round();
    for (idx, net) in st.networks.iter().take(6).enumerate() {
        let sel = st.selected_idx == Some(idx);
        let r = Rect::new(x0, y, cw, row_h);
        if is_visible(r, clip) {
            dl.fill_rect(
                r,
                alpha_scale(if sel { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            if sel {
                dl.fill_rect(
                    Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            let meta = format!("{} dBm · {}", net.signal_dbm, net.security.tag());
            let mw = measure_text(&meta, FontFace::PlexMonoRegular, (10.0 * dp).round());
            dl.draw_text(
                &meta,
                r.x + r.w - mw - 14.0 * dp,
                r.y + 15.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    &net.ssid,
                    FontFace::PlexSansMedium,
                    (12.5 * dp).round(),
                    (r.w - mw - 36.0 * dp).max(60.0),
                ),
                r.x + 14.0 * dp,
                r.y + 14.0 * dp,
                FontFace::PlexSansMedium,
                (12.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            dl.fill_rect(
                Rect::new(
                    r.x,
                    r.y + r.h - (1.0 * dp).max(1.0),
                    r.w,
                    (1.0 * dp).max(1.0),
                ),
                alpha_scale(pal.border_subtle, ss_alpha),
            );
            hits.push((clip_rect(r, clip), UiAction::WifiSelectNetwork(idx)));
        }
        y += row_h;
    }

    if let Some(net) = st.selected_network() {
        y += 8.0 * dp;
        if net.security != WifiSecurityUi::Open {
            let input_h = (42.0 * dp).round();
            let ir = Rect::new(x0, y, cw, input_h);
            if is_visible(ir, clip) {
                dl.fill_rect(ir, alpha_scale(pal.layer_02, ss_alpha));
                dl.stroke_rect(
                    ir,
                    1.0,
                    alpha_scale(
                        if st.password_focused {
                            pal.interactive
                        } else {
                            pal.border_strong
                        },
                        ss_alpha,
                    ),
                );
                let len = st.password_input.chars().count();
                let preview = if len == 0 {
                    if de {
                        "Tippen für WLAN-Passwort (OSK)".into()
                    } else {
                        "Tap to enter Wi-Fi password (OSK)".into()
                    }
                } else if st.password_visible {
                    st.password_input.clone()
                } else {
                    std::iter::repeat_n('•', len.min(24)).collect()
                };
                dl.draw_text(
                    &truncate_to_width(
                        &preview,
                        FontFace::PlexMonoRegular,
                        (12.0 * dp).round(),
                        ir.w - 24.0 * dp,
                    ),
                    ir.x + 12.0 * dp,
                    ir.y + 14.0 * dp,
                    FontFace::PlexMonoRegular,
                    (12.0 * dp).round(),
                    alpha_scale(
                        if len == 0 {
                            pal.text_helper
                        } else {
                            pal.text_primary
                        },
                        ss_alpha,
                    ),
                );
                hits.push((clip_rect(ir, clip), UiAction::WifiTogglePasswordFocus));
            }
            y += input_h + 6.0 * dp;
        }
        let c_lbl = if de { "Verbinden" } else { "Connect" };
        draw_carbon_button(
            dl,
            app,
            Rect::new(x0, y, cw, btn_h),
            c_lbl,
            CarbonIcon::Install,
            alpha_scale(pal.interactive, ss_alpha),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(pal.text_on_color, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::WifiConnect,
        );
        y += btn_h + 4.0 * dp;
    }

    if let Some(ref note) = st.status_note {
        dl.draw_text(
            &truncate_to_width(note, FontFace::PlexMonoRegular, (10.5 * dp).round(), cw),
            x0,
            y + 4.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.support_warning, ss_alpha),
        );
        y += 18.0 * dp;
    }
    y
}

#[allow(clippy::too_many_arguments)]
fn render_dios_setup(
    dl: &mut DisplayList,
    app: &AuraApp,
    dios: &crate::wizard::DiosSetupState,
    pal: Palette,
    scroll_y: f32,
    clip: (f32, f32),
    ss: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    use crate::wizard::{DiosGappsPreset, DiosInstallMode, DiosStep, DiosSuMode};

    let m = app.metrics;
    let dp = m.dp;
    let pad = (16.0 * dp).round();
    let vp = m.content_viewport;
    let x0 = vp.x + pad;
    let cw = (vp.w - pad * 2.0).max(160.0);
    let (_, ss_alpha) = part_curve(ss, 0);
    if ss_alpha <= 0.01 {
        return 0.0;
    }
    let de = app.language == Language::De;
    let card_bg = card_surface(pal, app);
    let mut y = vp.y + pad - scroll_y;
    let gap = (8.0 * dp).round();
    let btn_h = (46.0 * dp).round();
    let half_w = (cw - gap) * 0.5;

    // 4-step Carbon progress bar
    let labels = ["1 PRE-FLIGHT", "2 OPTIONS", "3 REVIEW", "4 FLASH"];
    let cur = dios.step.index();
    let sg = (2.0 * dp).max(1.0);
    let sw = (cw - sg * 3.0) / 4.0;
    for (i, lbl) in labels.iter().enumerate() {
        let r = Rect::new(x0 + i as f32 * (sw + sg), y, sw, (34.0 * dp).round());
        if is_visible(r, clip) {
            let done = i < cur || (dios.completed && dios.succeeded);
            let act = i == cur && !dios.completed;
            dl.fill_rect(
                r,
                alpha_scale(if act { pal.layer_selected } else { card_bg }, ss_alpha),
            );
            let rail = if done {
                pal.support_success
            } else if act {
                pal.interactive
            } else {
                pal.border_subtle
            };
            dl.fill_rect(
                Rect::new(r.x, r.y, r.w, (3.0 * dp).round()),
                alpha_scale(rail, ss_alpha),
            );
            let f = truncate_to_width(
                lbl,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                r.w - 8.0 * dp,
            );
            let tw = measure_text(&f, FontFace::PlexMonoRegular, (9.5 * dp).round());
            dl.draw_text(
                &f,
                r.x + ((r.w - tw) * 0.5).max(4.0),
                r.y + 12.0 * dp,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(
                    if act || done {
                        pal.text_primary
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
            );
        }
    }
    y += 46.0 * dp;

    let draw_row = |dl: &mut DisplayList, ry: f32, k: &str, v: &str, tag: &str, ok: bool| {
        let r = Rect::new(x0, ry, cw, (50.0 * dp).round());
        if is_visible(r, clip) {
            dl.fill_rect(r, alpha_scale(card_bg, ss_alpha));
            dl.fill_rect(
                Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                alpha_scale(if ok { pal.support_success } else { ibm::RED_60 }, ss_alpha),
            );
            draw_carbon_tag(
                dl,
                Rect::new(r.x + r.w - 82.0 * dp, r.y + 14.0 * dp, 68.0 * dp, 22.0 * dp),
                tag,
                alpha_scale(if ok { pal.tag_green_bg } else { ibm::RED_60 }, ss_alpha),
                alpha_scale(if ok { pal.tag_green_fg } else { ibm::WHITE }, ss_alpha),
                dp,
            );
            dl.draw_text(
                k,
                r.x + 14.0 * dp,
                r.y + 9.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    v,
                    FontFace::PlexSansRegular,
                    (12.5 * dp).round(),
                    (r.w - 108.0 * dp).max(60.0),
                ),
                r.x + 14.0 * dp,
                r.y + 25.0 * dp,
                FontFace::PlexSansRegular,
                (12.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            dl.fill_rect(
                Rect::new(r.x, r.y + r.h - 1.0, r.w, 1.0),
                alpha_scale(pal.border_subtle, ss_alpha),
            );
        }
        ry + r.h
    };

    match dios.step {
        DiosStep::Preflight => {
            y = draw_row(
                dl,
                y,
                "DEVICE ID",
                &format!(
                    "{} ({} · {})",
                    dios.device_name, dios.device_id, dios.soc_platform
                ),
                if dios.device_verified {
                    "MATCH"
                } else {
                    "BLOCK"
                },
                dios.device_verified,
            );
            y = draw_row(
                dl,
                y,
                "SLOT & STORAGE",
                &format!(
                    "{} → {} · {} MB free",
                    dios.active_slot, dios.target_slot, dios.free_storage_mb
                ),
                "READY",
                dios.free_storage_mb >= u64::from(dios.rom_size_mb),
            );
            y = draw_row(
                dl,
                y,
                "AURA-GAPPS",
                &dios.gapps_source_badge,
                if dios.online_mode { "NET" } else { "LOCAL" },
                true,
            );
            if let Some(ref reason) = dios.device_mismatch_reason {
                y += 8.0 * dp;
                dl.draw_text(
                    &truncate_to_width(reason, FontFace::PlexMonoRegular, (10.5 * dp).round(), cw),
                    x0,
                    y,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(ibm::RED_60, ss_alpha),
                );
                y += 18.0 * dp;
            }
            if dios.online_mode && app.wifi_ui.enabled {
                y += 10.0 * dp;
                y = render_recovery_wifi_card(dl, app, pal, x0, y, cw, dp, ss_alpha, clip, hits);
            }
            y += 16.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                if de { "Schließen" } else { "Close" },
                CarbonIcon::Exit,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosClose,
            );
            let ok = dios.can_advance_preflight();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + gap, y, half_w, btn_h),
                if de { "Optionen" } else { "Options" },
                CarbonIcon::ArrowRight,
                alpha_scale(if ok { pal.interactive } else { pal.layer_02 }, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(
                    if ok {
                        pal.text_on_color
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
                dp,
                clip,
                hits,
                UiAction::DiosNext,
            );
            y += btn_h + 24.0 * dp;
        }
        DiosStep::Options => {
            dl.draw_text(
                if de {
                    "DIOS INSTALLATION"
                } else {
                    "DIOS INSTALL MODE"
                },
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                "Clean Install",
                CarbonIcon::Install,
                alpha_scale(
                    if dios.install_mode == DiosInstallMode::CleanInstall {
                        pal.interactive
                    } else {
                        pal.button_secondary
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosSetInstallMode(DiosInstallMode::CleanInstall),
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + gap, y, half_w, btn_h),
                "Dirty Update",
                CarbonIcon::Rotate,
                alpha_scale(
                    if dios.install_mode == DiosInstallMode::DirtyUpdate {
                        pal.interactive
                    } else {
                        pal.button_secondary
                    },
                    ss_alpha,
                ),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosSetInstallMode(DiosInstallMode::DirtyUpdate),
            );
            y += btn_h + 14.0 * dp;

            dl.draw_text(
                "AURA-SU",
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;
            let mut su_modes = vec![DiosSuMode::Vanilla, DiosSuMode::AuraFull];
            if dios.avb_yellow_supported {
                su_modes.push(DiosSuMode::AuraVault);
            }
            for sm in su_modes {
                let r = Rect::new(x0, y, cw, (40.0 * dp).round());
                let active = dios.su_mode == sm;
                if is_visible(r, clip) {
                    dl.fill_rect(
                        r,
                        alpha_scale(if active { pal.layer_selected } else { card_bg }, ss_alpha),
                    );
                    if active {
                        dl.fill_rect(
                            Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                            alpha_scale(pal.interactive, ss_alpha),
                        );
                    }
                    dl.draw_text(
                        sm.label(app.language),
                        r.x + 14.0 * dp,
                        r.y + 13.0 * dp,
                        FontFace::PlexSansMedium,
                        (12.5 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    hits.push((clip_rect(r, clip), UiAction::DiosSetSuMode(sm)));
                }
                y += r.h + 2.0 * dp;
            }
            if dios.su_mode == DiosSuMode::AuraFull {
                let ar = Rect::new(x0, y + 4.0 * dp, cw, (38.0 * dp).round());
                if is_visible(ar, clip) {
                    dl.fill_rect(ar, alpha_scale(card_bg, ss_alpha));
                    let lbl = if dios.anchor_partition_enabled {
                        "[x] aura_core anchor"
                    } else {
                        "[ ] aura_core anchor"
                    };
                    dl.draw_text(
                        lbl,
                        ar.x + 14.0 * dp,
                        ar.y + 12.0 * dp,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    hits.push((clip_rect(ar, clip), UiAction::DiosToggleAnchor));
                }
                y += ar.h + 8.0 * dp;
            }
            y += 10.0 * dp;

            dl.draw_text(
                &format!("AURA-GAPPS · {} MB", dios.selected_gapps_mb()),
                x0,
                y,
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_helper, ss_alpha),
            );
            y += 20.0 * dp;
            for preset in DiosGappsPreset::ALL {
                let r = Rect::new(x0, y, cw, (36.0 * dp).round());
                let active = dios.gapps_preset == preset;
                if is_visible(r, clip) {
                    dl.fill_rect(
                        r,
                        alpha_scale(if active { pal.layer_selected } else { card_bg }, ss_alpha),
                    );
                    if active {
                        dl.fill_rect(
                            Rect::new(r.x, r.y, (3.0 * dp).round(), r.h),
                            alpha_scale(pal.interactive, ss_alpha),
                        );
                    }
                    dl.draw_text(
                        preset.label(app.language),
                        r.x + 14.0 * dp,
                        r.y + 11.0 * dp,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    hits.push((clip_rect(r, clip), UiAction::DiosSetGappsPreset(preset)));
                }
                y += r.h + 2.0 * dp;
            }
            y += 8.0 * dp;
            for (idx, gm) in dios.gapps_modules.iter().enumerate() {
                let r = Rect::new(x0, y, cw, (40.0 * dp).round());
                if is_visible(r, clip) {
                    dl.fill_rect(
                        r,
                        alpha_scale(
                            if gm.selected {
                                pal.layer_selected
                            } else {
                                card_bg
                            },
                            ss_alpha,
                        ),
                    );
                    let mark = if gm.selected { "[x]" } else { "[ ]" };
                    let txt = format!("{mark} {}", gm.label);
                    let sz_txt = format!("{} MB", gm.size_mb);
                    let sw_txt =
                        measure_text(&sz_txt, FontFace::PlexMonoRegular, (10.5 * dp).round());
                    dl.draw_text(
                        &sz_txt,
                        r.x + r.w - sw_txt - 14.0 * dp,
                        r.y + 13.0 * dp,
                        FontFace::PlexMonoRegular,
                        (10.5 * dp).round(),
                        alpha_scale(pal.text_helper, ss_alpha),
                    );
                    dl.draw_text(
                        &truncate_to_width(
                            &txt,
                            FontFace::PlexSansRegular,
                            (12.0 * dp).round(),
                            (r.w - sw_txt - 36.0 * dp).max(60.0),
                        ),
                        r.x + 14.0 * dp,
                        r.y + 13.0 * dp,
                        FontFace::PlexSansRegular,
                        (12.0 * dp).round(),
                        alpha_scale(pal.text_primary, ss_alpha),
                    );
                    hits.push((clip_rect(r, clip), UiAction::DiosToggleGappsModule(idx)));
                }
                y += r.h + 1.0 * dp;
            }
            y += 14.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                if de { "Zurück" } else { "Back" },
                CarbonIcon::ArrowLeft,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosBack,
            );
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + gap, y, half_w, btn_h),
                "Review",
                CarbonIcon::ArrowRight,
                alpha_scale(pal.interactive, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosNext,
            );
            y += btn_h + 24.0 * dp;
        }
        DiosStep::Review => {
            y = draw_row(
                dl,
                y,
                "DIOS PAYLOAD",
                &format!("{} MB → slot {}", dios.rom_size_mb, dios.target_slot),
                "ROM",
                true,
            );
            y = draw_row(
                dl,
                y,
                "AURA-GAPPS",
                &format!(
                    "{} MB ({})",
                    dios.selected_gapps_mb(),
                    dios.gapps_preset.label(app.language)
                ),
                "ADDON",
                true,
            );
            y = draw_row(
                dl,
                y,
                "TOTAL",
                &format!("{} MB", dios.total_install_mb()),
                "SUM",
                true,
            );
            y = draw_row(
                dl,
                y,
                "AURA-SU",
                dios.su_mode.label(app.language),
                "ROOT",
                true,
            );
            if dios.hw_confirm_required() {
                y += 10.0 * dp;
                let lbl = if dios.hw_confirmed {
                    if de {
                        "Hardware-Taste bestätigt"
                    } else {
                        "Hardware key confirmed"
                    }
                } else if de {
                    "Volume+ / Power drücken (Data Format)"
                } else {
                    "Press Volume+ / Power (Data Format)"
                };
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, btn_h),
                    lbl,
                    CarbonIcon::Shield,
                    alpha_scale(
                        if dios.hw_confirmed {
                            pal.support_success
                        } else {
                            pal.support_warning
                        },
                        ss_alpha,
                    ),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(ibm::WHITE, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::DiosConfirmHwKey,
                );
                y += btn_h + 10.0 * dp;
            }
            y += 10.0 * dp;
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0, y, half_w, btn_h),
                if de { "Zurück" } else { "Back" },
                CarbonIcon::ArrowLeft,
                alpha_scale(pal.button_secondary, ss_alpha),
                alpha_scale(pal.layer_hover, ss_alpha),
                alpha_scale(pal.text_on_color, ss_alpha),
                dp,
                clip,
                hits,
                UiAction::DiosBack,
            );
            let ok = dios.can_start_flash();
            draw_carbon_button(
                dl,
                app,
                Rect::new(x0 + half_w + gap, y, half_w, btn_h),
                if de { "Jetzt flashen" } else { "Flash DIOS" },
                CarbonIcon::Install,
                alpha_scale(if ok { pal.interactive } else { pal.layer_02 }, ss_alpha),
                alpha_scale(pal.interactive_hover, ss_alpha),
                alpha_scale(
                    if ok {
                        pal.text_on_color
                    } else {
                        pal.text_helper
                    },
                    ss_alpha,
                ),
                dp,
                clip,
                hits,
                UiAction::DiosStartFlash,
            );
            y += btn_h + 24.0 * dp;
        }
        DiosStep::Flashing => {
            let pct = (dios.progress.clamp(0.0, 1.0) * 100.0).round() as u32;
            y = draw_row(
                dl,
                y,
                "STATUS",
                &dios.phase_label,
                &format!("{pct}%"),
                !dios.completed || dios.succeeded,
            );
            let bar_r = Rect::new(x0, y + 8.0 * dp, cw, (8.0 * dp).round());
            if is_visible(bar_r, clip) {
                dl.fill_rect(bar_r, alpha_scale(pal.layer_02, ss_alpha));
                dl.fill_rect(
                    Rect::new(
                        bar_r.x,
                        bar_r.y,
                        (bar_r.w * dios.progress.clamp(0.0, 1.0)).round(),
                        bar_r.h,
                    ),
                    alpha_scale(pal.interactive, ss_alpha),
                );
            }
            y += 28.0 * dp;
            for line in dios.logs.iter().rev().take(10).rev() {
                dl.draw_text(
                    &truncate_to_width(line, FontFace::PlexMonoRegular, (10.5 * dp).round(), cw),
                    x0,
                    y,
                    FontFace::PlexMonoRegular,
                    (10.5 * dp).round(),
                    alpha_scale(pal.text_secondary, ss_alpha),
                );
                y += 18.0 * dp;
            }
            if dios.completed {
                y += 12.0 * dp;
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, btn_h),
                    if de { "Fertig" } else { "Done" },
                    CarbonIcon::Checkmark,
                    alpha_scale(pal.interactive, ss_alpha),
                    alpha_scale(pal.interactive_hover, ss_alpha),
                    alpha_scale(pal.text_on_color, ss_alpha),
                    dp,
                    clip,
                    hits,
                    UiAction::DiosClose,
                );
                y += btn_h + 24.0 * dp;
            }
        }
    }

    (y + scroll_y - vp.y).max(0.0)
}
