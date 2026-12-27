//! Dedicated IBM Carbon v11 renderers for `Root` sub-views:
//! - `Grants`: Direct Per-UID AURA-SU Grant Management + Physical `evdev` Hardware-Gate modal
//! - `AURA Tune`: Stage 1 Kernel Tuning Profiles, live node counter & Per-App Auto-Switch
//!
//! Strictly OS-free (`#![forbid(unsafe_code)]`) and reuses the exact Carbon v11 tokens
//! (`0px` corners, `1px` hairlines, `3px` left accent bar, IBM Plex Sans/Mono, EN/DE i18n).

#![forbid(unsafe_code)]

use crate::app::{AuraApp, UiAction};
use crate::capability::{CapabilityAvailability, CapabilityId};
use crate::display_list::DisplayList;
use crate::grants_ui::{
    GRANT_ROLE_FULL_ROOT, GRANT_ROLE_NETWORK_GUARD, GRANT_ROLE_ONE_SHOT, GRANT_ROLE_SYSFS_HARDWARE,
    GrantFilterMode, RootSubtab,
};
use crate::i18n::Language;
use crate::icons::CarbonIcon;
use crate::layout::Rect;
use crate::renderer::{
    alpha_scale, badge_colors, clip_rect, draw_carbon_button, draw_carbon_tag, draw_inline_notice,
    draw_text_wrapped_dl, is_visible,
};
use crate::settings::BadgeTone;
use crate::theme::{Palette, Rgba, ibm};
use crate::tune_ui::TuneProfileUi;
use crate::typography::{FontFace, measure_text, truncate_to_width, wrap_lines};

/// Draws the crisp IBM Carbon 3-tab sub-bar inside `NavTab::Root` (`Controls | Grants | AURA Tune`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_root_subtab_bar(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    x0: f32,
    y: f32,
    cw: f32,
    dp: f32,
    clip: (f32, f32),
    ss_alpha: f32,
    hits: &mut Vec<(Rect, UiAction)>,
) -> f32 {
    let s = app.strings();
    let tabs = [
        (s.root_subtab_controls, RootSubtab::Controls),
        (s.root_subtab_grants, RootSubtab::Grants),
        (s.root_subtab_tune, RootSubtab::Tune),
        (s.root_subtab_vault, RootSubtab::Vault),
    ];
    let gap = (2.0 * dp).round();
    let st_w = ((cw - gap * (tabs.len() as f32 - 1.0)) / tabs.len() as f32).floor();
    let st_h = (34.0 * dp).round();

    for (idx, (label, target)) in tabs.iter().enumerate() {
        let tr = Rect::new(x0 + idx as f32 * (st_w + gap), y, st_w, st_h);
        if ss_alpha > 0.01 && is_visible(tr, clip) {
            let active = app.root_subtab == *target;
            dl.fill_rect(
                tr,
                alpha_scale(if active { pal.layer_02 } else { pal.layer_01 }, ss_alpha),
            );
            if active {
                dl.fill_rect(
                    Rect::new(
                        tr.x,
                        tr.y + tr.h - (2.0 * dp).max(2.0),
                        tr.w,
                        (2.0 * dp).max(2.0),
                    ),
                    alpha_scale(pal.link_primary, ss_alpha),
                );
            }
            let font_sz = (11.5 * dp).round();
            let fit = truncate_to_width(label, FontFace::PlexSansMedium, font_sz, tr.w - 12.0 * dp);
            dl.draw_text(
                &fit,
                tr.x + 10.0 * dp,
                tr.y + ((st_h - font_sz * 1.25) * 0.5).round(),
                FontFace::PlexSansMedium,
                font_sz,
                alpha_scale(
                    if active {
                        pal.text_primary
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
            );
            hits.push((clip_rect(tr, clip), UiAction::SetRootSubtab(*target)));
        }
    }
    y + st_h + 12.0 * dp
}

/// Renders the `Root -> Grants` sub-view with filter chips, app cards, inline role toggles,
/// per-UID `su` shim switch, and honest capability gating.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_root_grants(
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
    let st = &app.grants_ui;
    let is_de = app.language == Language::De;

    if let Some(msg) = &app.status_banner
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
        y += 10.0 * dp;
    }

    // Honest UAPI / Capability status strip
    let cap_av = app.capability_availability(CapabilityId::KernelAppProfiles);
    let strip_h = (40.0 * dp).round();
    let strip = Rect::new(x0, y, cw, strip_h);
    if ss_alpha > 0.01 && is_visible(strip, clip) {
        let connected = st.uapi_connected || app.runtime_state.uapi_connected;
        let tone = if connected {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        };
        let (tbg, tfg) = badge_colors(tone, pal);
        dl.fill_rect(strip, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(
            strip,
            (1.0 * dp).max(1.0),
            alpha_scale(pal.border_subtle, ss_alpha),
        );
        let badge_txt = if connected {
            s.uapi_connected_label
        } else {
            s.uapi_offline_label
        };
        let bw = measure_text(badge_txt, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 16.0 * dp;
        draw_carbon_tag(
            dl,
            Rect::new(
                strip.x + 10.0 * dp,
                strip.y + (strip_h - (20.0 * dp).round()) * 0.5,
                bw,
                (20.0 * dp).round(),
            ),
            badge_txt,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        let summary = if let Some(b) = cap_av.badge() {
            format!("{} · {} active", b.label(), st.active_grant_count())
        } else {
            format!(
                "{} · {} / {} {}",
                s.uapi_engine_label,
                st.active_grant_count(),
                st.entries.len(),
                if is_de { "Apps" } else { "apps" }
            )
        };
        let sx = strip.x + 18.0 * dp + bw;
        dl.draw_text(
            &truncate_to_width(
                &summary,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                (strip.x + strip.w - sx - 10.0 * dp).max(40.0),
            ),
            sx,
            strip.y + (strip_h - (11.5 * dp).round()) * 0.5,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += strip_h + 10.0 * dp;

    if let CapabilityAvailability::Unavailable { .. } = cap_av
        && let Some(notice) = cap_av.inline_notice(s.root_subtab_grants, app.language)
    {
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            &notice,
            pal.support_warning,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
        y += 10.0 * dp;
    }

    y = crate::renderer_su_prompt::render_su_prompt_mode_card(
        dl, app, pal, x0, y, cw, card_bg, dp, clip, ss_alpha, hits,
    );

    // Filter chip bar + Refresh button
    let row_h = (32.0 * dp).round();
    let refresh_w = (88.0 * dp).round();
    let chips_w = (cw - refresh_w - 6.0 * dp).max(120.0);
    let chip_w = ((chips_w - 8.0 * dp) / 3.0).floor();
    let filters = [
        (if is_de { "Alle" } else { "All" }, GrantFilterMode::All),
        (
            if is_de { "Aktiv" } else { "Granted" },
            GrantFilterMode::GrantedOnly,
        ),
        (
            if is_de { "Nutzer" } else { "User" },
            GrantFilterMode::UserApps,
        ),
    ];
    for (idx, (lbl, mode)) in filters.iter().enumerate() {
        let cr = Rect::new(x0 + idx as f32 * (chip_w + 4.0 * dp), y, chip_w, row_h);
        if ss_alpha > 0.01 && is_visible(cr, clip) {
            let active = st.filter == *mode;
            dl.fill_rect(
                cr,
                alpha_scale(
                    if active {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    ss_alpha,
                ),
            );
            draw_carbon_tag(
                dl,
                cr,
                lbl,
                alpha_scale(
                    if active {
                        pal.interactive
                    } else {
                        pal.layer_02
                    },
                    ss_alpha,
                ),
                alpha_scale(
                    if active {
                        pal.text_on_color
                    } else {
                        pal.text_secondary
                    },
                    ss_alpha,
                ),
                dp,
            );
            hits.push((clip_rect(cr, clip), UiAction::GrantsSetFilter(*mode)));
        }
    }
    let rr = Rect::new(x0 + cw - refresh_w, y, refresh_w, row_h);
    if ss_alpha > 0.01 && is_visible(rr, clip) {
        draw_carbon_button(
            dl,
            app,
            rr,
            if is_de { "Neu" } else { "Sync" },
            CarbonIcon::Rotate,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_01, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::GrantsRefresh,
        );
    }
    y += row_h + 10.0 * dp;

    let filtered = st.filtered_entries();
    if filtered.is_empty() {
        let msg = if is_de {
            "Keine passenden Apps geladen. Tippe auf Neu oder verbinde aurad."
        } else {
            "No matching apps loaded. Tap Sync or connect aurad."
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
        return (y + 18.0 * dp + scroll_y) - vp_y;
    }

    let interactive = cap_av.is_available();
    for entry in filtered.iter().take(48) {
        let expanded = st.selected_uid == Some(entry.uid);
        let base_h = (56.0 * dp).round();
        let card_h = if expanded {
            base_h + (108.0 * dp).round()
        } else {
            base_h
        };
        let card = Rect::new(x0, y, cw, card_h);
        if ss_alpha > 0.01 && is_visible(card, clip) {
            let accent = if entry.granted {
                if (entry.roles_mask & GRANT_ROLE_FULL_ROOT) != 0 {
                    pal.support_warning
                } else {
                    pal.support_success
                }
            } else {
                pal.border_subtle
            };
            dl.fill_rect(card, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(
                card,
                (1.0 * dp).max(1.0),
                alpha_scale(pal.border_subtle, ss_alpha),
            );
            dl.fill_rect(
                Rect::new(card.x, card.y, (3.0 * dp).round(), card.h),
                alpha_scale(accent, ss_alpha),
            );

            // Header row (tap to expand/collapse)
            let hdr_hit = Rect::new(card.x, card.y, card.w, base_h);
            let badge_txt = entry.badge_label();
            let bw =
                measure_text(badge_txt, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 14.0 * dp;
            let (bbg, bfg) = badge_colors(
                if !entry.granted {
                    BadgeTone::Neutral
                } else if (entry.roles_mask & GRANT_ROLE_FULL_ROOT) != 0 {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Success
                },
                pal,
            );
            let max_title_w = (card.w - bw - 34.0 * dp).max(80.0);
            dl.draw_text(
                &truncate_to_width(
                    &entry.label,
                    FontFace::PlexSansMedium,
                    (13.0 * dp).round(),
                    max_title_w,
                ),
                card.x + 12.0 * dp,
                card.y + 10.0 * dp,
                FontFace::PlexSansMedium,
                (13.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            let sub_txt = format!("UID {} · {}", entry.uid, entry.package_name);
            dl.draw_text(
                &truncate_to_width(
                    &sub_txt,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    max_title_w,
                ),
                card.x + 12.0 * dp,
                card.y + 31.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    card.x + card.w - bw - 10.0 * dp,
                    card.y + 17.0 * dp,
                    bw,
                    (20.0 * dp).round(),
                ),
                badge_txt,
                alpha_scale(bbg, ss_alpha),
                alpha_scale(bfg, ss_alpha),
                dp,
            );
            hits.push((
                clip_rect(hdr_hit, clip),
                UiAction::GrantsSelectUid(entry.uid),
            ));

            // Expanded inline role controls
            if expanded {
                let mut iy = card.y + base_h + 2.0 * dp;
                dl.fill_rect(
                    Rect::new(card.x + 10.0 * dp, iy, card.w - 20.0 * dp, 1.0),
                    alpha_scale(pal.border_subtle, ss_alpha),
                );
                iy += 8.0 * dp;

                // 4 role buttons
                let roles = [
                    ("SYSFS", GRANT_ROLE_SYSFS_HARDWARE),
                    ("NET", GRANT_ROLE_NETWORK_GUARD),
                    ("1-SHOT 5m", GRANT_ROLE_ONE_SHOT),
                    ("FULL ROOT", GRANT_ROLE_FULL_ROOT),
                ];
                let rgap = (4.0 * dp).round();
                let rw = ((card.w - 24.0 * dp - rgap * 3.0) / 4.0).floor();
                let rh = (34.0 * dp).round();
                for (r_idx, (r_lbl, r_bit)) in roles.iter().enumerate() {
                    let br = Rect::new(card.x + 12.0 * dp + r_idx as f32 * (rw + rgap), iy, rw, rh);
                    let active = entry.has_role(*r_bit);
                    let bg = if !interactive {
                        pal.surface_disabled
                    } else if active {
                        if *r_bit == GRANT_ROLE_FULL_ROOT {
                            pal.support_warning
                        } else {
                            pal.interactive
                        }
                    } else {
                        pal.layer_02
                    };
                    let fg = if !interactive {
                        pal.text_helper
                    } else if active {
                        if *r_bit == GRANT_ROLE_FULL_ROOT {
                            pal.background
                        } else {
                            pal.text_on_color
                        }
                    } else {
                        pal.text_primary
                    };
                    draw_carbon_tag(
                        dl,
                        br,
                        r_lbl,
                        alpha_scale(bg, ss_alpha),
                        alpha_scale(fg, ss_alpha),
                        dp,
                    );
                    if interactive {
                        hits.push((
                            clip_rect(br, clip),
                            UiAction::GrantsSetRole {
                                uid: entry.uid,
                                role_bit: *r_bit,
                            },
                        ));
                    }
                }
                iy += rh + 8.0 * dp;

                // Bottom row: Per-UID su Shim toggle + Revoke danger button
                let revoke_w = (116.0 * dp).round();
                let shim_w = (card.w - 28.0 * dp - revoke_w).max(100.0);
                let bh = (36.0 * dp).round();
                let shim_on = entry.has_su_shim();
                let shim_lbl = format!(
                    "{}: {}",
                    s.grants_su_shim_label,
                    if shim_on {
                        if is_de { "AN" } else { "ON" }
                    } else if is_de {
                        "AUS"
                    } else {
                        "OFF"
                    }
                );
                let sr = Rect::new(card.x + 12.0 * dp, iy, shim_w, bh);
                let rv = Rect::new(card.x + card.w - revoke_w - 12.0 * dp, iy, revoke_w, bh);
                if interactive {
                    draw_carbon_button(
                        dl,
                        app,
                        sr,
                        &shim_lbl,
                        CarbonIcon::Terminal,
                        alpha_scale(if shim_on { pal.layer_01 } else { pal.layer_02 }, ss_alpha),
                        alpha_scale(pal.layer_01, ss_alpha),
                        alpha_scale(
                            if shim_on {
                                pal.support_success
                            } else {
                                pal.text_primary
                            },
                            ss_alpha,
                        ),
                        dp,
                        clip,
                        hits,
                        UiAction::GrantsToggleSuShim(entry.uid),
                    );
                    draw_carbon_button(
                        dl,
                        app,
                        rv,
                        s.grants_revoke_btn,
                        CarbonIcon::Exit,
                        alpha_scale(pal.support_error, ss_alpha),
                        alpha_scale(pal.support_error, ss_alpha),
                        alpha_scale(pal.text_on_color, ss_alpha),
                        dp,
                        clip,
                        hits,
                        UiAction::GrantsRevoke(entry.uid),
                    );
                } else {
                    draw_carbon_tag(
                        dl,
                        sr,
                        &shim_lbl,
                        alpha_scale(pal.surface_disabled, ss_alpha),
                        alpha_scale(pal.text_helper, ss_alpha),
                        dp,
                    );
                }
            }
        }
        y += card_h + 6.0 * dp;
    }

    (y + 18.0 * dp + scroll_y) - vp_y
}

/// Renders the `Root -> AURA Tune` sub-view with 2x2 profile grid, honest live kernel node
/// counter, and Per-App Auto-Switch configuration.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_root_tune(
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
    let st = &app.tune_ui.status;
    let is_de = app.language == Language::De;

    if let Some(msg) = &app.status_banner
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
        y += 10.0 * dp;
    }

    // 1. Live Kernel Nodes status card
    let status_h = (82.0 * dp).round();
    let scard = Rect::new(x0, y, cw, status_h);
    if ss_alpha > 0.01 && is_visible(scard, clip) {
        let tone = if st.live_probed && st.failed_nodes == 0 && st.matched_nodes > 0 {
            BadgeTone::Success
        } else if st.failed_nodes > 0 {
            BadgeTone::Danger
        } else {
            BadgeTone::Neutral
        };
        let (tbg, tfg) = badge_colors(tone, pal);
        dl.fill_rect(scard, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(
            scard,
            (1.0 * dp).max(1.0),
            alpha_scale(pal.border_subtle, ss_alpha),
        );
        dl.fill_rect(
            Rect::new(scard.x, scard.y, (3.0 * dp).round(), scard.h),
            alpha_scale(tfg, ss_alpha),
        );
        let badge_txt = if st.live_probed {
            format!(
                "{}/{} {}",
                st.matched_nodes,
                st.total_nodes,
                if is_de { "aktiv" } else { "active" }
            )
        } else if is_de {
            "NICHT GEPRÜFT".to_string()
        } else {
            "NOT PROBED".to_string()
        };
        let bw =
            measure_text(&badge_txt, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 16.0 * dp;
        dl.draw_text(
            s.tune_nodes_label,
            scard.x + 14.0 * dp,
            scard.y + 12.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_helper, ss_alpha),
        );
        draw_carbon_tag(
            dl,
            Rect::new(
                scard.x + scard.w - bw - 12.0 * dp,
                scard.y + 10.0 * dp,
                bw,
                (20.0 * dp).round(),
            ),
            &badge_txt,
            alpha_scale(tbg, ss_alpha),
            alpha_scale(tfg, ss_alpha),
            dp,
        );
        let meta_line = if st.live_probed {
            format!(
                "{}: {} · RAM {} MiB · skip {} · fail {}",
                s.tune_profile_label,
                st.active_profile.label(app.language),
                st.ram_mb,
                st.skipped_nodes,
                st.failed_nodes
            )
        } else {
            format!(
                "{}: {} · {}",
                s.tune_profile_label,
                st.active_profile.label(app.language),
                if is_de {
                    "Tippe auf Sync für Live-Knotenprüfung"
                } else {
                    "Tap Sync to probe live kernel nodes"
                }
            )
        };
        dl.draw_text(
            &truncate_to_width(
                &meta_line,
                FontFace::PlexMonoRegular,
                (10.5 * dp).round(),
                scard.w - 28.0 * dp,
            ),
            scard.x + 14.0 * dp,
            scard.y + 38.0 * dp,
            FontFace::PlexMonoRegular,
            (10.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        dl.draw_text(
            "ZSTD-ZRAM · MGLRU · TCP BBR · I/O · EAS uclamp",
            scard.x + 14.0 * dp,
            scard.y + 58.0 * dp,
            FontFace::PlexMonoRegular,
            (9.5 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let t_exp = app.tiles.is_expanded("tune_nodes");
        dl.draw_text(
            if t_exp { "▴" } else { "▾" },
            scard.x + scard.w - 22.0 * dp,
            scard.y + 56.0 * dp,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            alpha_scale(pal.link_primary, ss_alpha),
        );
        hits.push((
            clip_rect(scard, clip),
            UiAction::ToggleTileExpand("tune_nodes".into()),
        ));
    }
    y += status_h + 12.0 * dp;
    if app.tiles.is_expanded("tune_nodes") && ss_alpha > 0.01 {
        let bh = (56.0 * dp).round();
        let br = Rect::new(x0, y, cw, bh);
        if is_visible(br, clip) {
            dl.fill_rect(br, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(br, 1.0, alpha_scale(pal.link_primary, ss_alpha));
            let line = format!(
                "Matched {}/{} · Skipped {} · Failed {} · RAM {} MB",
                st.matched_nodes, st.total_nodes, st.skipped_nodes, st.failed_nodes, st.ram_mb
            );
            dl.draw_text(
                &truncate_to_width(
                    &line,
                    FontFace::PlexMonoRegular,
                    (10.0 * dp).round(),
                    cw - 28.0 * dp,
                ),
                br.x + 12.0 * dp,
                br.y + 20.0 * dp,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
        }
        y += bh + 10.0 * dp;
    }

    // 2. 2x2 Profile Selector Grid
    let gap = (6.0 * dp).round();
    let tile_w = ((cw - gap) * 0.5).floor();
    let tile_h = (68.0 * dp).round();
    for (idx, prof) in TuneProfileUi::ALL.iter().enumerate() {
        let col = idx % 2;
        let row = idx / 2;
        let tr = Rect::new(
            x0 + col as f32 * (tile_w + gap),
            y + row as f32 * (tile_h + gap),
            tile_w,
            tile_h,
        );
        if ss_alpha > 0.01 && is_visible(tr, clip) {
            let active = st.active_profile == *prof;
            dl.fill_rect(
                tr,
                alpha_scale(if active { pal.layer_02 } else { card_bg }, ss_alpha),
            );
            dl.stroke_rect(
                tr,
                (1.0 * dp).max(1.0),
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
                    Rect::new(tr.x, tr.y, (3.0 * dp).round(), tr.h),
                    alpha_scale(pal.link_primary, ss_alpha),
                );
            }
            dl.draw_text(
                prof.label(app.language),
                tr.x + 12.0 * dp,
                tr.y + 14.0 * dp,
                FontFace::PlexSansMedium,
                (13.5 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            dl.draw_text(
                &truncate_to_width(
                    prof.description(app.language),
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    tr.w - 22.0 * dp,
                ),
                tr.x + 12.0 * dp,
                tr.y + 40.0 * dp,
                FontFace::PlexMonoRegular,
                (9.5 * dp).round(),
                alpha_scale(pal.text_secondary, ss_alpha),
            );
            hits.push((clip_rect(tr, clip), UiAction::TuneSelectProfile(*prof)));
        }
    }
    y += 2.0 * tile_h + gap + 12.0 * dp;

    // 3. Per-App Auto-Switch Card
    let auto_hdr_h = (92.0 * dp).round();
    let acard = Rect::new(x0, y, cw, auto_hdr_h);
    if ss_alpha > 0.01 && is_visible(acard, clip) {
        dl.fill_rect(acard, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(
            acard,
            (1.0 * dp).max(1.0),
            alpha_scale(pal.border_subtle, ss_alpha),
        );
        dl.fill_rect(
            Rect::new(acard.x, acard.y, (3.0 * dp).round(), acard.h),
            alpha_scale(
                if st.auto_switch_enabled {
                    pal.support_success
                } else {
                    pal.border_subtle
                },
                ss_alpha,
            ),
        );
        dl.draw_text(
            s.tune_autoswitch_label,
            acard.x + 14.0 * dp,
            acard.y + 12.0 * dp,
            FontFace::PlexSansMedium,
            (13.5 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let fg_line = format!(
            "{}: {} · {}: {}",
            s.tune_fg_label,
            st.foreground_package.as_deref().unwrap_or("—"),
            s.tune_default_label,
            st.default_profile.label(app.language)
        );
        dl.draw_text(
            &truncate_to_width(
                &fg_line,
                FontFace::PlexMonoRegular,
                (10.0 * dp).round(),
                acard.w - 28.0 * dp,
            ),
            acard.x + 14.0 * dp,
            acard.y + 34.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
        let toggle_w = ((acard.w - 34.0 * dp) * 0.65).floor();
        let sync_w = (acard.w - 34.0 * dp - toggle_w).max(76.0);
        let bh = (32.0 * dp).round();
        let toggle_lbl = format!(
            "{}: {}",
            s.tune_autoswitch_short,
            if st.auto_switch_enabled {
                if is_de { "AN" } else { "ON" }
            } else if is_de {
                "AUS"
            } else {
                "OFF"
            }
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(acard.x + 14.0 * dp, acard.y + 52.0 * dp, toggle_w, bh),
            &toggle_lbl,
            CarbonIcon::Shield,
            alpha_scale(
                if st.auto_switch_enabled {
                    pal.interactive
                } else {
                    pal.layer_02
                },
                ss_alpha,
            ),
            alpha_scale(pal.interactive_hover, ss_alpha),
            alpha_scale(
                if st.auto_switch_enabled {
                    pal.text_on_color
                } else {
                    pal.text_primary
                },
                ss_alpha,
            ),
            dp,
            clip,
            hits,
            UiAction::TuneToggleAutoSwitch,
        );
        draw_carbon_button(
            dl,
            app,
            Rect::new(
                acard.x + 14.0 * dp + toggle_w + 6.0 * dp,
                acard.y + 52.0 * dp,
                sync_w,
                bh,
            ),
            if is_de { "Neu" } else { "Sync" },
            CarbonIcon::Rotate,
            alpha_scale(pal.layer_02, ss_alpha),
            alpha_scale(pal.layer_01, ss_alpha),
            alpha_scale(pal.text_primary, ss_alpha),
            dp,
            clip,
            hits,
            UiAction::TuneRefresh,
        );
    }
    y += auto_hdr_h + 8.0 * dp;

    // 4. Per-App Assignment List (assigned apps + user apps from Grants list)
    let mut pkg_rows: Vec<(String, Option<TuneProfileUi>)> = st
        .app_profiles
        .iter()
        .map(|(k, v)| (k.clone(), Some(*v)))
        .collect();
    for g in &app.grants_ui.entries {
        if !g.is_system && !st.app_profiles.contains_key(&g.package_name) {
            pkg_rows.push((g.package_name.clone(), None));
        }
    }
    for (pkg, prof_opt) in pkg_rows.iter().take(24) {
        let rh = (44.0 * dp).round();
        let rr = Rect::new(x0, y, cw, rh);
        if ss_alpha > 0.01 && is_visible(rr, clip) {
            dl.fill_rect(rr, alpha_scale(card_bg, ss_alpha));
            dl.stroke_rect(
                rr,
                (1.0 * dp).max(1.0),
                alpha_scale(pal.border_subtle, ss_alpha),
            );
            let tag_lbl = match prof_opt {
                Some(p) => p.label(app.language).to_uppercase(),
                None => s.tune_default_label.to_uppercase(),
            };
            let (bbg, bfg) = badge_colors(
                if prof_opt.is_some() {
                    BadgeTone::Info
                } else {
                    BadgeTone::Neutral
                },
                pal,
            );
            let bw =
                measure_text(&tag_lbl, FontFace::PlexMonoRegular, (9.5 * dp).round()) + 16.0 * dp;
            dl.draw_text(
                &truncate_to_width(
                    pkg,
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    (rr.w - bw - 30.0 * dp).max(80.0),
                ),
                rr.x + 12.0 * dp,
                rr.y + ((rh - (11.5 * dp).round()) * 0.5).round(),
                FontFace::PlexMonoRegular,
                (11.0 * dp).round(),
                alpha_scale(pal.text_primary, ss_alpha),
            );
            draw_carbon_tag(
                dl,
                Rect::new(
                    rr.x + rr.w - bw - 10.0 * dp,
                    rr.y + ((rh - (20.0 * dp).round()) * 0.5).round(),
                    bw,
                    (20.0 * dp).round(),
                ),
                &tag_lbl,
                alpha_scale(bbg, ss_alpha),
                alpha_scale(bfg, ss_alpha),
                dp,
            );
            hits.push((
                clip_rect(rr, clip),
                UiAction::TuneCycleAppProfile(pkg.clone()),
            ));
        }
        y += rh + 4.0 * dp;
    }

    (y + 18.0 * dp + scroll_y) - vp_y
}

/// Centered IBM Carbon overlay requiring physical Volume-Up confirmation for `ROLE_FULL_ROOT`.
pub(crate) fn render_hw_gate_modal(
    dl: &mut DisplayList,
    app: &AuraApp,
    pal: Palette,
    hits: &mut Vec<(Rect, UiAction)>,
) {
    let Some(ref pending) = app.grants_ui.pending_hw_gate else {
        return;
    };
    let s = app.strings();
    let dp = app.metrics.dp;
    let w = app.metrics.width as f32;
    let h = app.metrics.height as f32;
    dl.fill_rect(Rect::new(0.0, 0.0, w, h), Rgba::from_rgba(0, 0, 0, 178));

    let mw = (w - 32.0 * dp).clamp(260.0, 440.0 * dp);
    let mh = (224.0 * dp).round();
    let modal = Rect::new(((w - mw) * 0.5).round(), ((h - mh) * 0.5).round(), mw, mh);
    dl.fill_rect(modal, pal.layer_01);
    dl.stroke_rect(modal, (1.0 * dp).max(1.0), pal.support_warning);
    dl.fill_rect(
        Rect::new(modal.x, modal.y, modal.w, (3.0 * dp).round()),
        pal.support_warning,
    );

    dl.draw_text(
        s.grants_hw_gate_title,
        modal.x + 18.0 * dp,
        modal.y + 18.0 * dp,
        FontFace::PlexSansMedium,
        (16.0 * dp).round(),
        pal.text_primary,
    );
    let detail = format!("{} (UID {})", pending.package_name, pending.uid);
    dl.draw_text(
        &truncate_to_width(
            &detail,
            FontFace::PlexMonoRegular,
            (11.0 * dp).round(),
            modal.w - 36.0 * dp,
        ),
        modal.x + 18.0 * dp,
        modal.y + 48.0 * dp,
        FontFace::PlexMonoRegular,
        (11.0 * dp).round(),
        pal.support_warning,
    );
    draw_text_wrapped_dl(
        dl,
        s.grants_hw_gate_body,
        modal.x + 18.0 * dp,
        modal.y + 74.0 * dp,
        modal.w - 36.0 * dp,
        FontFace::PlexSansRegular,
        (12.5 * dp).round(),
        pal.text_secondary,
        Some(3),
    );

    let bh = (44.0 * dp).round();
    let by = modal.y + modal.h - bh - 16.0 * dp;
    let bw = ((modal.w - 44.0 * dp) * 0.5).floor();
    let clip = (0.0, h);
    draw_carbon_button(
        dl,
        app,
        Rect::new(modal.x + 18.0 * dp, by, bw, bh),
        s.cancel,
        CarbonIcon::Exit,
        pal.layer_02,
        pal.layer_01,
        pal.text_primary,
        dp,
        clip,
        hits,
        UiAction::GrantsCancelHwGate,
    );
    draw_carbon_button(
        dl,
        app,
        Rect::new(modal.x + 26.0 * dp + bw, by, bw, bh),
        if app.language == Language::De {
            "Vol+ Bestätigen"
        } else {
            "Vol+ Confirm"
        },
        CarbonIcon::Shield,
        pal.support_warning,
        pal.support_warning,
        pal.background,
        dp,
        clip,
        hits,
        UiAction::GrantsConfirmHwGate,
    );
}

/// Renders the `Root -> Vault` IBM Carbon v11 guided 5-step AVB Yellow Setup Wizard.
/// Strictly honest: never spoofs `AVB GREEN`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_root_vault(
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
    use crate::vault_ui::{VaultKeyMode, VaultWizardStep};

    let is_de = app.language == Language::De;
    let vt = &app.vault_ui;

    if let Some(msg) = &app.status_banner
        && ss_alpha > 0.01
    {
        let lower = msg.to_ascii_lowercase();
        let is_err = lower.contains("failed")
            || lower.contains("fehlgeschlagen")
            || lower.contains("error")
            || lower.contains("fehler");
        let accent = if is_err {
            pal.support_error
        } else {
            pal.link_primary
        };
        let fs = (12.0 * dp).round();
        let wrapped = wrap_lines(
            msg,
            fs,
            FontFace::PlexSansRegular,
            (cw - 28.0 * dp).max(40.0),
            Some(4),
        );
        let line_count = wrapped.len().clamp(1, 4) as f32;
        let h = ((20.0 * dp) + line_count * (fs * 1.38))
            .max(46.0 * dp)
            .round();
        let r = Rect::new(x0, y, cw, h);
        if is_visible(r, clip) {
            dl.fill_rect(r, alpha_scale(card_bg, ss_alpha));
            dl.fill_rect(Rect::new(r.x, r.y, (3.0 * dp).round(), r.h), accent);
            draw_text_wrapped_dl(
                dl,
                msg,
                r.x + 14.0 * dp,
                r.y + 10.0 * dp,
                r.w - 28.0 * dp,
                FontFace::PlexSansRegular,
                fs,
                pal.text_primary,
                Some(4),
            );
        }
        y += h + 8.0 * dp;
    }

    // 5-Step Wizard Progress Strip (IBM Carbon v11 tabs, 0px corners)
    let step_labels: [(&str, u8); 5] = if is_de {
        [
            ("1 KEY", 1),
            ("2 TEST", 2),
            ("3 CHECK", 3),
            ("4 SYNC", 4),
            ("5 LOCK", 5),
        ]
    } else {
        [
            ("1 KEY", 1),
            ("2 DRY", 2),
            ("3 CHECK", 3),
            ("4 SYNC", 4),
            ("5 LOCK", 5),
        ]
    };
    let live_step = VaultWizardStep::from_stage_slug(&vt.stage_slug).index();
    let active_step = vt.wizard_step.index();
    let tab_gap = (2.0 * dp).round();
    let tab_w = ((cw - tab_gap * 4.0) / 5.0).floor();
    let tab_h = (32.0 * dp).round();
    if ss_alpha > 0.01 {
        for (i, (label, idx)) in step_labels.iter().enumerate() {
            let tx = x0 + (i as f32) * (tab_w + tab_gap);
            let tr = Rect::new(tx, y, tab_w, tab_h);
            let is_active = active_step == *idx;
            let is_done = *idx < live_step || vt.stage_slug == "vault_locked_yellow";
            if is_visible(tr, clip) {
                dl.fill_rect(
                    tr,
                    alpha_scale(if is_active { pal.layer_02 } else { card_bg }, ss_alpha),
                );
                dl.stroke_rect(tr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                if is_active {
                    dl.fill_rect(
                        Rect::new(
                            tr.x,
                            tr.y + tr.h - (3.0 * dp).max(2.0),
                            tr.w,
                            (3.0 * dp).max(2.0),
                        ),
                        alpha_scale(pal.interactive, ss_alpha),
                    );
                } else if is_done {
                    dl.fill_rect(
                        Rect::new(
                            tr.x,
                            tr.y + tr.h - (2.0 * dp).max(2.0),
                            tr.w,
                            (2.0 * dp).max(2.0),
                        ),
                        alpha_scale(pal.support_success, ss_alpha),
                    );
                }
                let tw = measure_text(label, FontFace::PlexMonoRegular, (9.5 * dp).round());
                dl.draw_text(
                    label,
                    tr.x + ((tr.w - tw) * 0.5).max(2.0),
                    tr.y + ((tr.h - 10.0 * dp) * 0.5).round(),
                    FontFace::PlexMonoRegular,
                    (9.5 * dp).round(),
                    alpha_scale(
                        if is_active {
                            pal.text_primary
                        } else if is_done {
                            pal.support_success
                        } else {
                            pal.text_secondary
                        },
                        ss_alpha,
                    ),
                );
                hits.push((tr, UiAction::VaultSelectStep(*idx)));
            }
        }
    }
    y += tab_h + 10.0 * dp;

    // Header status card (3px left accent bar, 0px corners)
    let hdr_h = (82.0 * dp).round();
    let hdr_r = Rect::new(x0, y, cw, hdr_h);
    if ss_alpha > 0.01 && is_visible(hdr_r, clip) {
        let vbs = vt.verified_boot_state.to_ascii_lowercase();
        let (title, accent) = if vt.avb_yellow_active || vbs == "yellow" {
            ("AVB YELLOW · AURA VAULT", pal.support_warning)
        } else if vt.bootloader_locked == Some(true) && vbs == "green" {
            ("AVB GREEN · LOCKED", pal.support_success)
        } else if vt.bootloader_locked == Some(false) || vbs == "orange" {
            ("AVB ORANGE · UNLOCKED", pal.support_warning)
        } else if is_de {
            ("OFFENER BOOTLOADER / UNGEPRÜFT", pal.border_strong)
        } else {
            ("UNLOCKED / NOT ENROLLED", pal.border_strong)
        };
        dl.fill_rect(hdr_r, alpha_scale(card_bg, ss_alpha));
        dl.stroke_rect(hdr_r, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
        dl.fill_rect(
            Rect::new(hdr_r.x, hdr_r.y, (3.0 * dp).max(3.0), hdr_r.h),
            alpha_scale(accent, ss_alpha),
        );
        let dev_tag = if vt.device_codename.is_empty() {
            "AURA VAULT · AVB2 CUSTOM ROOT".to_string()
        } else {
            format!(
                "AURA VAULT · {} {}",
                vt.device_codename.to_ascii_uppercase(),
                vt.active_slot
            )
        };
        dl.draw_text(
            &dev_tag,
            hdr_r.x + 14.0 * dp,
            hdr_r.y + 10.0 * dp,
            FontFace::PlexMonoRegular,
            (9.5 * dp).round(),
            alpha_scale(accent, ss_alpha),
        );
        dl.draw_text(
            title,
            hdr_r.x + 14.0 * dp,
            hdr_r.y + 28.0 * dp,
            FontFace::PlexSansMedium,
            (15.0 * dp).round(),
            alpha_scale(pal.text_primary, ss_alpha),
        );
        let fp = vt
            .pkmd_fingerprint
            .as_deref()
            .map(|h| format!("pkmd {}...", &h[..16.min(h.len())]))
            .unwrap_or_else(|| {
                if is_de {
                    "Kein pkmd.bin registriert".to_string()
                } else {
                    "No pkmd.bin enrolled".to_string()
                }
            });
        dl.draw_text(
            &fp,
            hdr_r.x + 14.0 * dp,
            hdr_r.y + 54.0 * dp,
            FontFace::PlexMonoRegular,
            (10.0 * dp).round(),
            alpha_scale(pal.text_secondary, ss_alpha),
        );
    }
    y += hdr_h + 10.0 * dp;

    let draw_row =
        |dl: &mut DisplayList, yy: f32, label: &str, badge: &str, tone: BadgeTone| -> f32 {
            let row_h = (40.0 * dp).round();
            let rr = Rect::new(x0, yy, cw, row_h);
            if ss_alpha > 0.01 && is_visible(rr, clip) {
                dl.fill_rect(rr, alpha_scale(card_bg, ss_alpha));
                dl.stroke_rect(rr, 1.0, alpha_scale(pal.border_subtle, ss_alpha));
                dl.draw_text(
                    label,
                    rr.x + 12.0 * dp,
                    rr.y + ((row_h - 11.5 * dp) * 0.5).round(),
                    FontFace::PlexSansRegular,
                    (11.5 * dp).round(),
                    alpha_scale(pal.text_primary, ss_alpha),
                );
                let (tbg, tfg) = badge_colors(tone, pal);
                let bw =
                    measure_text(badge, FontFace::PlexMonoRegular, (10.0 * dp).round()) + 14.0 * dp;
                draw_carbon_tag(
                    dl,
                    Rect::new(
                        rr.x + rr.w - bw - 10.0 * dp,
                        rr.y + ((row_h - 22.0 * dp) * 0.5).round(),
                        bw,
                        (22.0 * dp).round(),
                    ),
                    badge,
                    tbg,
                    tfg,
                    dp,
                );
            }
            yy + row_h + 2.0 * dp
        };

    let draw_passphrase_box =
        |dl: &mut DisplayList, yy: f32, hits: &mut Vec<(Rect, UiAction)>| -> f32 {
            let box_h = (42.0 * dp).round();
            let br = Rect::new(x0, yy, cw, box_h);
            if ss_alpha > 0.01 && is_visible(br, clip) {
                dl.fill_rect(br, alpha_scale(pal.layer_01, ss_alpha));
                dl.stroke_rect(
                    br,
                    if vt.passphrase_focused { 2.0 } else { 1.0 },
                    alpha_scale(
                        if vt.passphrase_focused {
                            pal.interactive
                        } else {
                            pal.border_strong
                        },
                        ss_alpha,
                    ),
                );
                let has_pw = !vt.passphrase_input.is_empty();
                let text_max_w = if has_pw {
                    (br.w - 84.0 * dp).max(40.0)
                } else {
                    (br.w - 24.0 * dp).max(40.0)
                };
                let display_pw = if !has_pw {
                    if is_de {
                        "Vault-Passphrase (tippen zum Eingeben)".to_string()
                    } else {
                        "Vault passphrase (tap to type)".to_string()
                    }
                } else if vt.passphrase_visible {
                    if vt.passphrase_focused {
                        format!("{}_", vt.passphrase_input)
                    } else {
                        vt.passphrase_input.clone()
                    }
                } else {
                    let dots: String =
                        std::iter::repeat_n('•', vt.passphrase_input.chars().count()).collect();
                    if vt.passphrase_focused {
                        format!("{dots}_")
                    } else {
                        dots
                    }
                };
                dl.draw_text(
                    &truncate_to_width(
                        &display_pw,
                        FontFace::PlexMonoRegular,
                        (11.0 * dp).round(),
                        text_max_w,
                    ),
                    br.x + 12.0 * dp,
                    br.y + ((box_h - 11.5 * dp) * 0.5).round(),
                    FontFace::PlexMonoRegular,
                    (11.0 * dp).round(),
                    alpha_scale(
                        if !has_pw {
                            pal.text_helper
                        } else {
                            pal.text_primary
                        },
                        ss_alpha,
                    ),
                );
                if has_pw {
                    let toggle_w = (56.0 * dp).round();
                    let toggle_r = Rect::new(
                        br.x + br.w - toggle_w - 6.0 * dp,
                        br.y + ((box_h - (24.0 * dp).round()) * 0.5).round(),
                        toggle_w,
                        (24.0 * dp).round(),
                    );
                    let focus_r =
                        Rect::new(br.x, br.y, (br.w - toggle_w - 10.0 * dp).max(40.0), br.h);
                    hits.push((focus_r, UiAction::VaultTogglePassphraseFocus));
                    let lbl = if vt.passphrase_visible {
                        "HIDE"
                    } else {
                        "SHOW"
                    };
                    draw_carbon_tag(
                        dl,
                        toggle_r,
                        lbl,
                        alpha_scale(
                            if vt.passphrase_visible {
                                pal.interactive
                            } else {
                                pal.layer_02
                            },
                            ss_alpha,
                        ),
                        alpha_scale(
                            if vt.passphrase_visible {
                                ibm::WHITE
                            } else {
                                pal.text_primary
                            },
                            ss_alpha,
                        ),
                        dp,
                    );
                    hits.push((toggle_r, UiAction::VaultTogglePassphraseReveal));
                } else {
                    hits.push((br, UiAction::VaultTogglePassphraseFocus));
                }
            }
            yy + box_h + 8.0 * dp
        };

    let bh = (40.0 * dp).round();
    let gap = (8.0 * dp).round();
    let hw = ((cw - gap) * 0.5).floor();

    match vt.wizard_step {
        VaultWizardStep::Step1Key => {
            let bl_badge = match vt.bootloader_locked {
                Some(false) => ("UNLOCKED", BadgeTone::Success),
                Some(true) => ("LOCKED", BadgeTone::Warning),
                None => ("UNKNOWN", BadgeTone::Neutral),
            };
            y = draw_row(dl, y, "Bootloader", bl_badge.0, bl_badge.1);
            y = draw_row(
                dl,
                y,
                "SELinux",
                if vt.selinux_enforcing {
                    "ENFORCING"
                } else {
                    "CHECK"
                },
                if vt.selinux_enforcing {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                if is_de {
                    "OEM-Entsperrung"
                } else {
                    "OEM Unlocking"
                },
                if vt.oem_unlock_allowed { "ON" } else { "OFF" },
                if vt.oem_unlock_allowed {
                    BadgeTone::Success
                } else {
                    BadgeTone::Danger
                },
            );
            y = draw_row(
                dl,
                y,
                "init_boot Budget (<= 8 MiB)",
                if vt.init_boot_budget_ok {
                    "OK"
                } else {
                    "CHECK"
                },
                if vt.init_boot_budget_ok {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y += 8.0 * dp;
            y = draw_passphrase_box(dl, y, hits);
            if ss_alpha > 0.01 {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, bh),
                    if is_de {
                        "Vault-Key erzeugen (RSA-4096)"
                    } else {
                        "Generate Vault Key (RSA-4096)"
                    },
                    CarbonIcon::Shield,
                    pal.interactive,
                    pal.interactive,
                    ibm::WHITE,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultGenerateKey,
                );
            }
            y += bh + 10.0 * dp;
        }
        VaultWizardStep::Step2DryRun => {
            if ss_alpha > 0.01 {
                let info = if is_de {
                    "Pflicht-Trockentest (entsperrt): Stock-Backup -> Patch init_boot -> Sign vbmeta -> Verify -> Flash auf aktiven Slot."
                } else {
                    "Mandatory unlocked dry-run: stock backup -> patch init_boot -> sign vbmeta -> verify -> flash active slot."
                };
                y = draw_inline_notice(
                    dl,
                    x0,
                    y,
                    cw,
                    info,
                    pal.link_primary,
                    pal,
                    alpha_scale(card_bg, ss_alpha),
                    dp,
                    clip,
                );
                y += 8.0 * dp;
            }
            y = draw_passphrase_box(dl, y, hits);
            if ss_alpha > 0.01 {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, bh),
                    if is_de {
                        "Trockentest vorbereiten & flashen"
                    } else {
                        "Prepare & Flash Dry-Run"
                    },
                    CarbonIcon::Terminal,
                    pal.interactive,
                    pal.interactive,
                    ibm::WHITE,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultDryRunFlash,
                );
                y += bh + 8.0 * dp;
                if vt.stage_slug == "dry_run_flashed" {
                    draw_carbon_button(
                        dl,
                        app,
                        Rect::new(x0, y, cw, bh),
                        if is_de {
                            "Jetzt neu starten (noch entsperrt)"
                        } else {
                            "Reboot Now (Still Unlocked)"
                        },
                        CarbonIcon::Shield,
                        pal.support_warning,
                        pal.support_warning,
                        ibm::GRAY_100,
                        dp,
                        clip,
                        hits,
                        UiAction::VaultRebootUnlocked,
                    );
                    y += bh + 8.0 * dp;
                }
                if vt.has_stock_backup {
                    draw_carbon_button(
                        dl,
                        app,
                        Rect::new(x0, y, cw, bh),
                        if is_de {
                            "Stock-Backup wiederherstellen"
                        } else {
                            "Restore Stock Backup"
                        },
                        CarbonIcon::Warning,
                        pal.support_error,
                        pal.support_error,
                        ibm::WHITE,
                        dp,
                        clip,
                        hits,
                        UiAction::VaultDryRunRestore,
                    );
                    y += bh + 8.0 * dp;
                }
            }
        }
        VaultWizardStep::Step3Verify => {
            y = draw_row(
                dl,
                y,
                if is_de {
                    "Neue Boot-ID nach Reboot"
                } else {
                    "New boot_id After Reboot"
                },
                if vt.boot_id_changed { "OK" } else { "WAIT" },
                if vt.boot_id_changed {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                "aura_su.ko Live",
                if vt.aura_su_live { "ACTIVE" } else { "OFFLINE" },
                if vt.aura_su_live {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                "SELinux Enforcing",
                if vt.selinux_enforcing {
                    "ENFORCING"
                } else {
                    "NO"
                },
                if vt.selinux_enforcing {
                    BadgeTone::Success
                } else {
                    BadgeTone::Danger
                },
            );
            y = draw_row(
                dl,
                y,
                "Custom-Key in vbmeta (flags = 0)",
                if vt.vbmeta_key_matched {
                    "VERIFIED"
                } else {
                    "PENDING"
                },
                if vt.vbmeta_key_matched {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                if is_de {
                    "OEM-Entsperrung"
                } else {
                    "OEM Unlocking"
                },
                if vt.oem_unlock_allowed { "ON" } else { "OFF" },
                if vt.oem_unlock_allowed {
                    BadgeTone::Success
                } else {
                    BadgeTone::Danger
                },
            );
            y += 8.0 * dp;
            if ss_alpha > 0.01 {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, hw, bh),
                    if is_de {
                        "Pre-Lock-Prüfung"
                    } else {
                        "Pre-Lock Check"
                    },
                    CarbonIcon::Terminal,
                    pal.interactive,
                    pal.interactive,
                    ibm::WHITE,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultRunPrelockCheck,
                );
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0 + hw + gap, y, hw, bh),
                    if is_de {
                        "Stock Restore"
                    } else {
                        "Restore Stock"
                    },
                    CarbonIcon::Warning,
                    pal.layer_02,
                    pal.border_strong,
                    pal.text_primary,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultDryRunRestore,
                );
            }
            y += bh + 10.0 * dp;
            if ss_alpha > 0.01 && vt.stage_slug == "dry_run_flashed" && !vt.boot_id_changed {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, bh),
                    if is_de {
                        "Jetzt neu starten (noch entsperrt)"
                    } else {
                        "Reboot Now (Still Unlocked)"
                    },
                    CarbonIcon::Shield,
                    pal.support_warning,
                    pal.support_warning,
                    ibm::GRAY_100,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultRebootUnlocked,
                );
                y += bh + 10.0 * dp;
            }
        }
        VaultWizardStep::Step4Handoff => {
            if ss_alpha > 0.01 {
                let msg = if vt.handoff_ready {
                    if is_de {
                        "BEREIT FÜR WEBFLASH-HANDSHAKE: Gerät per USB mit webflash.html verbinden und auf 'Mit AURA synchronisieren' klicken."
                    } else {
                        "READY FOR WEBFLASH HANDSHAKE: Connect via USB to webflash.html and click 'Sync with AURA'."
                    }
                } else if is_de {
                    "Gesperrt: Bitte zuerst Schritt 2 & 3 (Unlocked-Trockentest + Pre-Lock-Check) erfolgreich abschließen."
                } else {
                    "Locked: Complete Steps 2 & 3 (unlocked dry-run + pre-lock check) first."
                };
                y = draw_inline_notice(
                    dl,
                    x0,
                    y,
                    cw,
                    msg,
                    if vt.handoff_ready {
                        pal.support_success
                    } else {
                        pal.support_warning
                    },
                    pal,
                    alpha_scale(card_bg, ss_alpha),
                    dp,
                    clip,
                );
                y += 8.0 * dp;
            }
            y = draw_row(
                dl,
                y,
                "Handoff Manifest",
                if vt.handoff_ready { "READY" } else { "BLOCKED" },
                if vt.handoff_ready {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                "vault-keys.enc (AURAVLT1)",
                if vt.has_vault_keys { "0600" } else { "MISSING" },
                if vt.has_vault_keys {
                    BadgeTone::Info
                } else {
                    BadgeTone::Warning
                },
            );
            y += 8.0 * dp;
            if ss_alpha > 0.01 {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, cw, bh),
                    if is_de {
                        "Status aktualisieren"
                    } else {
                        "Refresh Status"
                    },
                    CarbonIcon::Terminal,
                    pal.layer_02,
                    pal.border_strong,
                    pal.text_primary,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultRefreshState,
                );
            }
            y += bh + 10.0 * dp;
        }
        VaultWizardStep::Step5ActiveYellow => {
            y = draw_row(
                dl,
                y,
                "dm-verity (flags = 0)",
                if vt.dm_verity_flags_zero {
                    "ENFORCED"
                } else {
                    "UNVERIFIED"
                },
                if vt.dm_verity_flags_zero {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                if is_de {
                    "Chain-Prüfung (AVB2)"
                } else {
                    "Chain Verification"
                },
                if vt.last_chain_verified {
                    "VERIFIED"
                } else {
                    "UNVERIFIED"
                },
                if vt.last_chain_verified {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y = draw_row(
                dl,
                y,
                "FRP-Write-Guard",
                if vt.frp_guard_active {
                    "LOCKED (-EACCES)"
                } else {
                    "INACTIVE"
                },
                if vt.frp_guard_active {
                    BadgeTone::Success
                } else {
                    BadgeTone::Neutral
                },
            );
            y = draw_row(
                dl,
                y,
                "otacerts.zip (VFS System)",
                if vt.otacerts_vfs_active {
                    "MOUNTED"
                } else {
                    "STOCK"
                },
                if vt.otacerts_vfs_active {
                    BadgeTone::Info
                } else {
                    BadgeTone::Neutral
                },
            );
            y = draw_row(
                dl,
                y,
                "Virtual-A/B Merge Guard",
                if vt.vab_merge_clean {
                    "CLEAN"
                } else {
                    "WAIT / UNKNOWN"
                },
                if vt.vab_merge_clean {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                },
            );
            y += 8.0 * dp;
            let key_label = match (vt.key_mode, is_de) {
                (VaultKeyMode::OnDeviceEncrypted, false) => "Key: On-Device (0600)",
                (VaultKeyMode::OnDeviceEncrypted, true) => "Key: Gerät (0600)",
                (VaultKeyMode::ZeroKeyOnDevice, false) => "Key: Zero-Key Mode",
                (VaultKeyMode::ZeroKeyOnDevice, true) => "Key: Zero-Key-Modus",
            };
            if ss_alpha > 0.01 {
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0, y, hw, bh),
                    key_label,
                    CarbonIcon::Shield,
                    pal.layer_02,
                    pal.layer_01,
                    pal.text_primary,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultToggleKeyMode,
                );
                draw_carbon_button(
                    dl,
                    app,
                    Rect::new(x0 + hw + gap, y, hw, bh),
                    if is_de {
                        "vault-keys.enc Import"
                    } else {
                        "Re-import Vault"
                    },
                    CarbonIcon::Terminal,
                    pal.interactive,
                    pal.interactive,
                    ibm::WHITE,
                    dp,
                    clip,
                    hits,
                    UiAction::VaultReimportKey,
                );
            }
            y += bh + 10.0 * dp;
        }
    }

    if ss_alpha > 0.01 {
        let note = if is_de {
            "AVB Yellow nutzt deinen eigenen Key (SELF_SIGNED). Volles dm-verity aktiv; Play Integrity STRONG wird nie vorgetäuscht."
        } else {
            "AVB Yellow uses your custom key (SELF_SIGNED). Full dm-verity active; Play Integrity STRONG is never spoofed."
        };
        y = draw_inline_notice(
            dl,
            x0,
            y,
            cw,
            note,
            pal.support_warning,
            pal,
            alpha_scale(card_bg, ss_alpha),
            dp,
            clip,
        );
    }
    y += 12.0 * dp;

    (y - (vp_y - scroll_y)).max(0.0)
}

#[cfg(test)]
mod vault_wizard_tests {
    use super::*;
    use crate::WizardManifest;
    use crate::theme::ThemeId;
    use crate::vault_ui::VaultWizardStep;

    #[test]
    fn vault_wizard_renders_all_five_steps_in_en_de_and_dark_light_themes() {
        for (theme, lang) in [
            (ThemeId::Gray100, Language::En),
            (ThemeId::White, Language::De),
        ] {
            let mut app = AuraApp::new(WizardManifest::builtin_demo(), 540, 960);
            app.theme = theme;
            app.language = lang;
            app.splash.active = false;
            app.onboarding.active = false;
            app.active_tab = crate::app::NavTab::Root;
            app.root_subtab = RootSubtab::Vault;
            app.vault_ui.device_codename = "cheetah".into();
            app.vault_ui.active_slot = "_b".into();
            app.vault_ui.pkmd_fingerprint = Some("ab".repeat(32));
            app.vault_ui.has_stock_backup = true;
            app.vault_ui.has_vault_keys = true;

            for slug in [
                "idle",
                "key_ready",
                "dry_run_flashed",
                "dry_run_verified",
                "vault_locked_yellow",
            ] {
                app.vault_ui.apply_stage_slug(slug);
                assert_eq!(
                    app.vault_ui.wizard_step,
                    VaultWizardStep::from_stage_slug(slug)
                );
                let dl = app.render_display_list();
                assert!(!dl.is_empty());
            }
        }
    }
}
