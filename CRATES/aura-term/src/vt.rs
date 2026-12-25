//! Pure-Rust OS-free VT100 / ANSI / xterm-256color / 24-bit TrueColor terminal emulator
//! with scrollback ringbuffer, URL/path detection, dirty-row tracking, and RLE encoding
//! for AURA's compact `OP_DRAW_TERMINAL_GRID` DisplayList opcode.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Terminal color supporting default theme, 16/256-color palette, and 24-bit TrueColor RGB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TermColor {
    #[default]
    DefaultFg,
    DefaultBg,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

impl TermColor {
    pub fn to_rgb(self, default_fg: [u8; 3], default_bg: [u8; 3]) -> [u8; 3] {
        match self {
            Self::DefaultFg => default_fg,
            Self::DefaultBg => default_bg,
            Self::Indexed(idx) => xterm_256_to_rgb(idx),
            Self::Rgb(r, g, b) => [r, g, b],
        }
    }
}

/// Bitflags for cell text attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TermAttr {
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub reverse: bool,
}

/// Single character cell inside the terminal grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermCell {
    pub ch: char,
    pub fg: TermColor,
    pub bg: TermColor,
    pub attr: TermAttr,
}

impl Default for TermCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: TermColor::DefaultFg,
            bg: TermColor::DefaultBg,
            attr: TermAttr::default(),
        }
    }
}

/// Run-length-encoded span inside one dirty row for compact DisplayList transmission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RleRowSpan {
    pub fg: TermColor,
    pub bg: TermColor,
    pub attr: TermAttr,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyRowDelta {
    pub row: u16,
    pub spans: Vec<RleRowSpan>,
}

/// Lightweight ANSI/VT state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VtParseState {
    Ground,
    Escape,
    Csi,
}

/// OS-free VT terminal buffer with dirty-row diffing and scrollback ringbuffer.
#[derive(Debug, Clone)]
pub struct TerminalGrid {
    cols: usize,
    rows: usize,
    cells: Vec<TermCell>,
    dirty_rows: Vec<bool>,
    scrollback: VecDeque<Vec<TermCell>>,
    max_scrollback: usize,
    cursor_col: usize,
    cursor_row: usize,
    cur_fg: TermColor,
    cur_bg: TermColor,
    cur_attr: TermAttr,
    parse_state: VtParseState,
    csi_buf: String,
}

impl TerminalGrid {
    pub fn new(cols: usize, rows: usize, max_scrollback: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            cells: vec![TermCell::default(); cols * rows],
            dirty_rows: vec![true; rows],
            scrollback: VecDeque::new(),
            max_scrollback,
            cursor_col: 0,
            cursor_row: 0,
            cur_fg: TermColor::DefaultFg,
            cur_bg: TermColor::DefaultBg,
            cur_attr: TermAttr::default(),
            parse_state: VtParseState::Ground,
            csi_buf: String::new(),
        }
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_col, self.cursor_row)
    }

    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    pub fn cell(&self, col: usize, row: usize) -> Option<&TermCell> {
        if col < self.cols && row < self.rows {
            Some(&self.cells[row * self.cols + col])
        } else {
            None
        }
    }

    /// Feeds raw UTF-8/ANSI bytes into the terminal state machine.
    pub fn feed_str(&mut self, input: &str) {
        for ch in input.chars() {
            self.feed_char(ch);
        }
    }

    fn feed_char(&mut self, ch: char) {
        match self.parse_state {
            VtParseState::Ground => match ch {
                '\x1b' => self.parse_state = VtParseState::Escape,
                '\r' => self.cursor_col = 0,
                '\n' => self.newline(),
                '\x08' => self.cursor_col = self.cursor_col.saturating_sub(1),
                '\t' => {
                    let next = ((self.cursor_col / 8) + 1) * 8;
                    self.cursor_col = next.min(self.cols - 1);
                }
                c if !c.is_control() => self.put_char(c),
                _ => {}
            },
            VtParseState::Escape => {
                if ch == '[' {
                    self.csi_buf.clear();
                    self.parse_state = VtParseState::Csi;
                } else {
                    self.parse_state = VtParseState::Ground;
                }
            }
            VtParseState::Csi => {
                if ch.is_ascii_digit() || ch == ';' || ch == '?' {
                    if self.csi_buf.len() < 64 {
                        self.csi_buf.push(ch);
                    }
                } else {
                    self.exec_csi(ch);
                    self.parse_state = VtParseState::Ground;
                }
            }
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.newline();
        }
        let idx = self.cursor_row * self.cols + self.cursor_col;
        self.cells[idx] = TermCell {
            ch,
            fg: self.cur_fg,
            bg: self.cur_bg,
            attr: self.cur_attr,
        };
        self.dirty_rows[self.cursor_row] = true;
        self.cursor_col += 1;
    }

    fn newline(&mut self) {
        if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        } else {
            let removed: Vec<TermCell> = self.cells.drain(0..self.cols).collect();
            if self.max_scrollback > 0 {
                if self.scrollback.len() >= self.max_scrollback {
                    self.scrollback.pop_front();
                }
                self.scrollback.push_back(removed);
            }
            self.cells
                .resize(self.cols * self.rows, TermCell::default());
            self.dirty_rows.fill(true);
        }
    }

    fn exec_csi(&mut self, final_ch: char) {
        let params: Vec<u32> = self
            .csi_buf
            .trim_start_matches('?')
            .split(';')
            .filter_map(|p| {
                if p.is_empty() {
                    Some(0)
                } else {
                    p.parse().ok()
                }
            })
            .collect();
        match final_ch {
            'm' => self.apply_sgr(&params),
            'H' | 'f' => {
                let r = params.first().copied().unwrap_or(1).max(1) as usize - 1;
                let c = params.get(1).copied().unwrap_or(1).max(1) as usize - 1;
                self.cursor_row = r.min(self.rows - 1);
                self.cursor_col = c.min(self.cols - 1);
            }
            'J' => {
                let mode = params.first().copied().unwrap_or(0);
                if mode == 2 || mode == 3 {
                    self.cells.fill(TermCell::default());
                    self.dirty_rows.fill(true);
                    self.cursor_col = 0;
                    self.cursor_row = 0;
                }
            }
            'K' => {
                let start = self.cursor_row * self.cols + self.cursor_col;
                let end = (self.cursor_row + 1) * self.cols;
                for c in &mut self.cells[start..end] {
                    *c = TermCell::default();
                }
                self.dirty_rows[self.cursor_row] = true;
            }
            _ => {}
        }
    }

    fn apply_sgr(&mut self, params: &[u32]) {
        if params.is_empty() {
            self.reset_sgr();
            return;
        }
        let mut i = 0usize;
        while i < params.len() {
            match params[i] {
                0 => self.reset_sgr(),
                1 => self.cur_attr.bold = true,
                2 => self.cur_attr.dim = true,
                3 => self.cur_attr.italic = true,
                4 => self.cur_attr.underline = true,
                7 => self.cur_attr.reverse = true,
                22 => {
                    self.cur_attr.bold = false;
                    self.cur_attr.dim = false;
                }
                23 => self.cur_attr.italic = false,
                24 => self.cur_attr.underline = false,
                27 => self.cur_attr.reverse = false,
                30..=37 => self.cur_fg = TermColor::Indexed((params[i] - 30) as u8),
                39 => self.cur_fg = TermColor::DefaultFg,
                40..=47 => self.cur_bg = TermColor::Indexed((params[i] - 40) as u8),
                49 => self.cur_bg = TermColor::DefaultBg,
                90..=97 => self.cur_fg = TermColor::Indexed((params[i] - 90 + 8) as u8),
                100..=107 => self.cur_bg = TermColor::Indexed((params[i] - 100 + 8) as u8),
                38 => {
                    if params.get(i + 1) == Some(&5)
                        && let Some(&idx) = params.get(i + 2)
                    {
                        self.cur_fg = TermColor::Indexed(idx.min(255) as u8);
                        i += 2;
                    } else if params.get(i + 1) == Some(&2)
                        && let (Some(&r), Some(&g), Some(&b)) =
                            (params.get(i + 2), params.get(i + 3), params.get(i + 4))
                    {
                        self.cur_fg =
                            TermColor::Rgb(r.min(255) as u8, g.min(255) as u8, b.min(255) as u8);
                        i += 4;
                    }
                }
                48 => {
                    if params.get(i + 1) == Some(&5)
                        && let Some(&idx) = params.get(i + 2)
                    {
                        self.cur_bg = TermColor::Indexed(idx.min(255) as u8);
                        i += 2;
                    } else if params.get(i + 1) == Some(&2)
                        && let (Some(&r), Some(&g), Some(&b)) =
                            (params.get(i + 2), params.get(i + 3), params.get(i + 4))
                    {
                        self.cur_bg =
                            TermColor::Rgb(r.min(255) as u8, g.min(255) as u8, b.min(255) as u8);
                        i += 4;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn reset_sgr(&mut self) {
        self.cur_fg = TermColor::DefaultFg;
        self.cur_bg = TermColor::DefaultBg;
        self.cur_attr = TermAttr::default();
    }

    /// Returns the plain text line for a visible row (trimmed right).
    pub fn row_text(&self, row: usize) -> String {
        if row >= self.rows {
            return String::new();
        }
        let s: String = self.cells[row * self.cols..(row + 1) * self.cols]
            .iter()
            .map(|c| c.ch)
            .collect();
        s.trim_end().to_string()
    }

    /// Extracts dirty rows as compact RLE spans and resets dirty flags.
    pub fn take_dirty_rle_rows(&mut self) -> Vec<DirtyRowDelta> {
        let mut out = Vec::new();
        for row in 0..self.rows {
            if !self.dirty_rows[row] {
                continue;
            }
            self.dirty_rows[row] = false;
            let mut spans: Vec<RleRowSpan> = Vec::new();
            for col in 0..self.cols {
                let cell = self.cells[row * self.cols + col];
                if let Some(last) = spans.last_mut()
                    && last.fg == cell.fg
                    && last.bg == cell.bg
                    && last.attr == cell.attr
                {
                    last.text.push(cell.ch);
                } else {
                    spans.push(RleRowSpan {
                        fg: cell.fg,
                        bg: cell.bg,
                        attr: cell.attr,
                        text: cell.ch.to_string(),
                    });
                }
            }
            out.push(DirtyRowDelta {
                row: row as u16,
                spans,
            });
        }
        out
    }

    /// Detects URLs (`https://...`, `http://...`) and absolute Android/Linux paths inside a row.
    pub fn detect_links_in_row(&self, row: usize) -> Vec<String> {
        let text = self.row_text(row);
        text.split_whitespace()
            .filter(|tok| {
                tok.starts_with("https://")
                    || tok.starts_with("http://")
                    || (tok.starts_with('/') && tok.len() > 2 && !tok.starts_with("//"))
            })
            .map(|tok| tok.trim_end_matches(&[',', '.', ';', ')'][..]).to_string())
            .collect()
    }
}

pub fn xterm_256_to_rgb(idx: u8) -> [u8; 3] {
    const ANSI16: [[u8; 3]; 16] = [
        [22, 22, 22],
        [250, 77, 86],
        [66, 190, 101],
        [241, 194, 27],
        [69, 137, 255],
        [190, 149, 255],
        [51, 177, 255],
        [244, 244, 244],
        [111, 111, 111],
        [255, 131, 137],
        [111, 220, 140],
        [252, 220, 105],
        [120, 169, 255],
        [212, 187, 255],
        [130, 207, 255],
        [255, 255, 255],
    ];
    if idx < 16 {
        return ANSI16[idx as usize];
    }
    if idx < 232 {
        let n = idx - 16;
        let r = n / 36;
        let g = (n % 36) / 6;
        let b = n % 6;
        let map = |c: u8| if c == 0 { 0 } else { 55 + c * 40 };
        return [map(r), map(g), map(b)];
    }
    let gray = 8 + (idx - 232) * 10;
    [gray, gray, gray]
}
