use crate::i18n::{Language, Strings};
use crate::input::{InputEvent, KeyCode};
use crate::layout::UiMetrics;
use crate::renderer::render_app;
use crate::schema::{PageKind, WizardManifest, WizardPage};
use crate::theme::ThemeId;
use tiny_skia::Pixmap;

/// Result of handling an input event or tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOutcome {
    Idle,
    Redraw,
    Exit,
}

/// Core interactive AROMA 2.0 application state machine.
#[derive(Debug, Clone)]
pub struct AromaApp {
    pub manifest: WizardManifest,
    pub page_index: usize,
    pub theme: ThemeId,
    pub language: Language,
    pub metrics: UiMetrics,
    pub install_phase: usize,
    pub install_progress: f32,
    pub slot_label: String,
    pub status_hint: String,
}

impl AromaApp {
    pub fn new(manifest: WizardManifest, width: u32, height: u32) -> Self {
        let theme = manifest.default_theme;
        Self {
            manifest,
            page_index: 0,
            theme,
            language: Language::En,
            metrics: UiMetrics::compute(width, height),
            install_phase: 0,
            install_progress: 0.0,
            slot_label: "SLOT A · RUST".into(),
            status_hint: "AROMA 2.0".into(),
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.metrics = UiMetrics::compute(width, height);
    }

    pub fn current_page(&self) -> &WizardPage {
        &self.manifest.pages[self.page_index.min(self.manifest.pages.len() - 1)]
    }

    pub fn current_page_mut(&mut self) -> &mut WizardPage {
        let idx = self.page_index.min(self.manifest.pages.len() - 1);
        &mut self.manifest.pages[idx]
    }

    pub fn strings(&self) -> Strings {
        Strings::for_lang(self.language)
    }

    pub fn advance_install(&mut self, delta: f32) -> FrameOutcome {
        if self.current_page().kind != PageKind::Install {
            return FrameOutcome::Idle;
        }
        if self.install_progress >= 1.0 {
            return FrameOutcome::Idle;
        }
        let phases = self.current_page().phases.len().max(1);
        self.install_progress = (self.install_progress + delta).clamp(0.0, 1.0);
        self.install_phase = ((self.install_progress * phases as f32) as usize).min(phases - 1);
        FrameOutcome::Redraw
    }

    pub fn handle_event(&mut self, event: InputEvent) -> FrameOutcome {
        match event {
            InputEvent::TouchUp { x, y } => self.handle_tap(x as f32, y as f32),
            InputEvent::KeyPress(KeyCode::Back) => {
                if self.page_index > 0 {
                    self.page_index -= 1;
                    FrameOutcome::Redraw
                } else {
                    FrameOutcome::Exit
                }
            }
            InputEvent::KeyPress(KeyCode::Select) => self.trigger_primary(),
            InputEvent::KeyPress(KeyCode::VolumeUp) => {
                self.theme = self.theme.next();
                FrameOutcome::Redraw
            }
            InputEvent::KeyPress(KeyCode::VolumeDown) => {
                self.language = self.language.toggle();
                FrameOutcome::Redraw
            }
            _ => FrameOutcome::Idle,
        }
    }

    fn handle_tap(&mut self, x: f32, y: f32) -> FrameOutcome {
        if self.metrics.theme_btn.contains(x, y) {
            self.theme = self.theme.next();
            return FrameOutcome::Redraw;
        }
        if self.metrics.lang_btn.contains(x, y) {
            self.language = self.language.toggle();
            return FrameOutcome::Redraw;
        }
        if self.metrics.primary_btn.contains(x, y) {
            return self.trigger_primary();
        }
        let has_secondary = self.page_index > 0 && self.current_page().kind != PageKind::Install;
        if has_secondary && self.metrics.secondary_btn.contains(x, y) {
            self.page_index -= 1;
            return FrameOutcome::Redraw;
        }

        // Check menu / checklist item taps.
        let kind = self.current_page().kind;
        if matches!(kind, PageKind::Menu | PageKind::Checklist) {
            let count = self.current_page().items.len();
            let top_offset = (76.0 * self.metrics.dp).round();
            let rects = self.metrics.list_item_rects(count, top_offset);
            for (idx, rect) in rects.iter().enumerate() {
                if rect.contains(x, y) {
                    let page = self.current_page_mut();
                    match kind {
                        PageKind::Menu => {
                            for (i, item) in page.items.iter_mut().enumerate() {
                                item.selected = i == idx;
                            }
                        }
                        PageKind::Checklist => {
                            page.items[idx].selected = !page.items[idx].selected;
                        }
                        _ => {}
                    }
                    return FrameOutcome::Redraw;
                }
            }
        }
        FrameOutcome::Idle
    }

    fn trigger_primary(&mut self) -> FrameOutcome {
        if self.page_index + 1 < self.manifest.pages.len() {
            self.page_index += 1;
            if self.current_page().kind == PageKind::Install {
                self.install_phase = 0;
                self.install_progress = 0.25;
            }
            FrameOutcome::Redraw
        } else {
            FrameOutcome::Exit
        }
    }

    /// Render the current UI state into a fresh RGBA8888 `tiny_skia::Pixmap`.
    pub fn render(&self) -> Option<Pixmap> {
        render_app(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigates_and_cycles_themes() {
        let mut app = AromaApp::new(WizardManifest::builtin_demo(), 1080, 2400);
        assert_eq!(app.page_index, 0);
        let initial_theme = app.theme;

        // Tap theme button
        let tx = (app.metrics.theme_btn.x + 10.0) as i32;
        let ty = (app.metrics.theme_btn.y + 10.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: tx, y: ty }),
            FrameOutcome::Redraw
        );
        assert_ne!(app.theme, initial_theme);

        // Tap primary button -> advances to hub
        let px = (app.metrics.primary_btn.x + 20.0) as i32;
        let py = (app.metrics.primary_btn.y + 20.0) as i32;
        assert_eq!(
            app.handle_event(InputEvent::TouchUp { x: px, y: py }),
            FrameOutcome::Redraw
        );
        assert_eq!(app.page_index, 1);

        // Render must produce a non-empty pixmap
        let pix = app.render().expect("render pixmap");
        assert_eq!(pix.width(), 1080);
        assert_eq!(pix.height(), 2400);
    }
}
