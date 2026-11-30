//! Terminal emulation for the mobile shell: `alacritty_terminal` parses the
//! byte stream and keeps the grid; Kotlin only renders flat snapshots.
//!
//! A snapshot is column-major-free: `cols × rows` cells, each a code point,
//! an RGB foreground/background already resolved through the palette, and a
//! bit set of attributes — cheap to move across the FFI and to draw on a
//! Canvas without knowing anything about ANSI.

use std::sync::{Arc, Mutex};

use std::collections::HashMap;

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb};
use tokio::sync::mpsc;

/// Cell attribute bits in [`GridSnapshot::flags`].
pub mod flag {
    pub const BOLD: u8 = 1 << 0;
    pub const ITALIC: u8 = 1 << 1;
    pub const UNDERLINE: u8 = 1 << 2;
    pub const STRIKEOUT: u8 = 1 << 3;
    pub const DIM: u8 = 1 << 4;
    /// Double-width character; the next cell is its spacer.
    pub const WIDE: u8 = 1 << 5;
    /// Second half of a wide character: draw nothing.
    pub const WIDE_SPACER: u8 = 1 << 6;
    pub const HIDDEN: u8 = 1 << 7;
}

/// Colours the emulator resolves named/indexed colours against. All values
/// are `0xRRGGBB`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TerminalPalette {
    pub foreground: u32,
    pub background: u32,
    pub cursor: u32,
    /// The 16 ANSI colours (normal 0–7, bright 8–15).
    pub ansi: Vec<u32>,
}

impl TerminalPalette {
    /// Labterm Dark.
    pub fn labterm_dark() -> Self {
        Self {
            foreground: 0xECECEA,
            background: 0x0B0B0A,
            cursor: 0xF59A23,
            ansi: vec![
                0x1E1E1C, 0xF2555A, 0x3ECF8E, 0xF5C84C, 0x5AA9FF, 0xE879F9, 0x4FD1C5, 0xC9C9C4,
                0x8F8F8A, 0xFF7B7F, 0x6EE0AB, 0xFFDB7A, 0x8CC5FF, 0xF0A6FB, 0x84E7DD, 0xF2F2EF,
            ],
        }
    }

    fn ansi(&self, i: usize) -> u32 {
        self.ansi.get(i).copied().unwrap_or(self.foreground)
    }

    fn indexed(&self, i: u8) -> u32 {
        match i {
            0..=15 => self.ansi(i as usize),
            16..=231 => {
                let i = i as u32 - 16;
                let step = |v: u32| if v == 0 { 0 } else { 55 + v * 40 };
                let r = step(i / 36);
                let g = step((i / 6) % 6);
                let b = step(i % 6);
                (r << 16) | (g << 8) | b
            }
            232..=255 => {
                let v = 8 + (i as u32 - 232) * 10;
                (v << 16) | (v << 8) | v
            }
        }
    }

    fn named(&self, c: NamedColor) -> u32 {
        match c {
            NamedColor::Black => self.ansi(0),
            NamedColor::Red => self.ansi(1),
            NamedColor::Green => self.ansi(2),
            NamedColor::Yellow => self.ansi(3),
            NamedColor::Blue => self.ansi(4),
            NamedColor::Magenta => self.ansi(5),
            NamedColor::Cyan => self.ansi(6),
            NamedColor::White => self.ansi(7),
            NamedColor::BrightBlack => self.ansi(8),
            NamedColor::BrightRed => self.ansi(9),
            NamedColor::BrightGreen => self.ansi(10),
            NamedColor::BrightYellow => self.ansi(11),
            NamedColor::BrightBlue => self.ansi(12),
            NamedColor::BrightMagenta => self.ansi(13),
            NamedColor::BrightCyan => self.ansi(14),
            NamedColor::BrightWhite => self.ansi(15),
            NamedColor::Foreground | NamedColor::BrightForeground => self.foreground,
            NamedColor::DimForeground => dim(self.foreground),
            NamedColor::Background => self.background,
            NamedColor::Cursor => self.cursor,
            NamedColor::DimBlack => dim(self.ansi(0)),
            NamedColor::DimRed => dim(self.ansi(1)),
            NamedColor::DimGreen => dim(self.ansi(2)),
            NamedColor::DimYellow => dim(self.ansi(3)),
            NamedColor::DimBlue => dim(self.ansi(4)),
            NamedColor::DimMagenta => dim(self.ansi(5)),
            NamedColor::DimCyan => dim(self.ansi(6)),
            NamedColor::DimWhite => dim(self.ansi(7)),
        }
    }
}

fn dim(c: u32) -> u32 {
    let f = |v: u32| (v * 2 / 3) & 0xFF;
    (f((c >> 16) & 0xFF) << 16) | (f((c >> 8) & 0xFF) << 8) | f(c & 0xFF)
}

fn rgb(c: Rgb) -> u32 {
    ((c.r as u32) << 16) | ((c.g as u32) << 8) | c.b as u32
}

/// A run of text with one look, `0xRRGGBB` colours and [`flag`] bits.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StyledSpan {
    pub text: String,
    pub fg: u32,
    pub bg: u32,
    pub flags: u8,
}

/// One line of a replayed recording.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StyledLine {
    pub spans: Vec<StyledSpan>,
}

/// Replay a recorded byte stream at its recorded size and return what a
/// terminal would show in its scrollback, with colours resolved through
/// `palette`.
pub fn replay(body: &[u8], cols: u16, rows: u16, palette: TerminalPalette) -> Vec<StyledLine> {
    let (mut emu, _signals) = Emulator::new(
        cols,
        rows,
        labterm_core::terminal::MAX_SCROLLBACK_LINES,
        palette,
    );
    emu.feed(body);
    emu.styled_lines()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CursorStyle {
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

/// Everything needed to paint one frame.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GridSnapshot {
    pub cols: u16,
    pub rows: u16,
    /// Row-major, `cols × rows` entries each: Unicode scalar per cell
    /// (0 = blank / wide spacer), resolved `0xRRGGBB` colours, attribute
    /// bits from [`flag`].
    pub chars: Vec<u32>,
    pub fg: Vec<u32>,
    pub bg: Vec<u32>,
    pub flags: Vec<u8>,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor: CursorStyle,
    /// Lines scrolled back into history (0 = live view).
    pub display_offset: u32,
    /// Scrollback lines available.
    pub history: u32,
    pub background: u32,
    /// Application asked for mouse reports (touch → mouse events).
    pub mouse_reporting: bool,
    /// Alternate screen active (no scrollback; wheel → arrow keys).
    pub alt_screen: bool,
    /// Bracketed paste mode enabled.
    pub bracketed_paste: bool,
    /// Application cursor keys mode.
    pub app_cursor: bool,
    /// OSC 8 hyperlink targets; a cell's link is `bg >> 24` (1-based, 0 = none).
    pub links: Vec<String>,
}

/// Bytes per cell in [`GridFrame::cells`].
pub const CELL_BYTES: usize = 12;

/// [`GridSnapshot`] packed for the FFI: one byte array instead of three
/// boxed lists, so a frame costs a single copy on the Kotlin side.
///
/// `cells` holds `cols × rows` little-endian triples of `u32`:
/// `[code point, flags << 24 | fg RGB, link index << 24 | bg RGB]`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GridFrame {
    pub cols: u16,
    pub rows: u16,
    pub cells: Vec<u8>,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor: CursorStyle,
    pub display_offset: u32,
    pub history: u32,
    pub background: u32,
    pub mouse_reporting: bool,
    pub alt_screen: bool,
    pub bracketed_paste: bool,
    pub app_cursor: bool,
    /// OSC 8 hyperlink targets, indexed by the top byte of a cell's `bg` (1-based).
    pub links: Vec<String>,
}

impl GridSnapshot {
    pub fn pack(self) -> GridFrame {
        let n = self.chars.len();
        let mut cells = Vec::with_capacity(n * CELL_BYTES);
        for i in 0..n {
            cells.extend_from_slice(&self.chars[i].to_le_bytes());
            let fg = (self.fg[i] & 0x00FF_FFFF) | ((self.flags[i] as u32) << 24);
            cells.extend_from_slice(&fg.to_le_bytes());
            cells.extend_from_slice(&self.bg[i].to_le_bytes());
        }
        GridFrame {
            cols: self.cols,
            rows: self.rows,
            cells,
            cursor_col: self.cursor_col,
            cursor_row: self.cursor_row,
            cursor: self.cursor,
            display_offset: self.display_offset,
            history: self.history,
            background: self.background,
            links: self.links,
            mouse_reporting: self.mouse_reporting,
            alt_screen: self.alt_screen,
            bracketed_paste: self.bracketed_paste,
            app_cursor: self.app_cursor,
        }
    }
}

/// Side effects the emulator raises while parsing.
#[derive(Debug)]
pub enum TermSignal {
    /// Reply to write back to the remote (DA, DSR, colour queries…).
    PtyWrite(Vec<u8>),
    Title(Option<String>),
    Bell,
    /// OSC 52 copy request.
    Clipboard(String),
}

struct Proxy {
    tx: mpsc::UnboundedSender<TermSignal>,
    size: Arc<Mutex<(u16, u16)>>,
}

impl EventListener for Proxy {
    fn send_event(&self, event: Event) {
        let signal = match event {
            Event::PtyWrite(s) => TermSignal::PtyWrite(s.into_bytes()),
            Event::Title(t) => TermSignal::Title(Some(t)),
            Event::ResetTitle => TermSignal::Title(None),
            Event::Bell => TermSignal::Bell,
            Event::ClipboardStore(_, text) => TermSignal::Clipboard(text),
            Event::ColorRequest(index, fmt) => {
                // Answer with our palette so `tput`-style probes do not hang.
                let c = default_color(index);
                TermSignal::PtyWrite(fmt(c).into_bytes())
            }
            Event::TextAreaSizeRequest(fmt) => {
                let (cols, rows) = *self.size.lock().expect("size poisoned");
                let size = alacritty_terminal::event::WindowSize {
                    num_lines: rows,
                    num_cols: cols,
                    cell_width: 1,
                    cell_height: 1,
                };
                TermSignal::PtyWrite(fmt(size).into_bytes())
            }
            _ => return,
        };
        let _ = self.tx.send(signal);
    }
}

fn default_color(index: usize) -> Rgb {
    let p = TerminalPalette::labterm_dark();
    let c = if index < 256 {
        p.indexed(index as u8)
    } else if index == NamedColor::Background as usize {
        p.background
    } else if index == NamedColor::Cursor as usize {
        p.cursor
    } else {
        p.foreground
    };
    Rgb {
        r: (c >> 16) as u8,
        g: (c >> 8) as u8,
        b: c as u8,
    }
}

#[derive(Clone, Copy)]
struct Size {
    cols: u16,
    rows: u16,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows as usize
    }
    fn screen_lines(&self) -> usize {
        self.rows as usize
    }
    fn columns(&self) -> usize {
        self.cols as usize
    }
}

/// A spot in the terminal text, in scrollback-absolute coordinates (see
/// [`Emulator::input_mark`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputMark {
    pub line: i64,
    pub col: usize,
}

/// One match of [`Emulator::search`]: `line` counts from the top of the
/// scrollback (same space as [`InputMark`]), `col`/`len` in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SearchHit {
    pub line: i64,
    pub col: u32,
    pub len: u32,
}

/// The emulator: feed bytes, take snapshots.
pub struct Emulator {
    term: Term<Proxy>,
    parser: Processor,
    palette: TerminalPalette,
    size: Size,
    proxy_size: Arc<Mutex<(u16, u16)>>,
}

impl Emulator {
    pub fn new(
        cols: u16,
        rows: u16,
        scrollback: u32,
        palette: TerminalPalette,
    ) -> (Self, mpsc::UnboundedReceiver<TermSignal>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let size = Size {
            cols: cols.max(2),
            rows: rows.max(1),
        };
        let proxy_size = Arc::new(Mutex::new((size.cols, size.rows)));
        let proxy = Proxy {
            tx,
            size: proxy_size.clone(),
        };
        let config = Config {
            scrolling_history: labterm_core::terminal::clamp_scrollback(scrollback) as usize,
            ..Config::default()
        };
        let term = Term::new(config, &size, proxy);
        (
            Self {
                term,
                parser: Processor::new(),
                palette,
                size,
                proxy_size,
            },
            rx,
        )
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.term, bytes);
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let size = Size {
            cols: cols.max(2),
            rows: rows.max(1),
        };
        if size.cols == self.size.cols && size.rows == self.size.rows {
            return;
        }
        self.size = size;
        *self.proxy_size.lock().expect("size poisoned") = (size.cols, size.rows);
        self.term.resize(size);
    }

    pub fn set_palette(&mut self, palette: TerminalPalette) {
        self.palette = palette;
    }

    pub fn scroll(&mut self, delta: i32) {
        self.term.scroll_display(Scroll::Delta(delta));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    /// Scroll so that scrollback-absolute `line` is the top visible row (or
    /// as close as the history allows).
    pub fn scroll_to_line(&mut self, line: i64) {
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let target = (history - line).clamp(0, history);
        let delta = target - grid.display_offset() as i64;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(
                delta.clamp(i32::MIN as i64, i32::MAX as i64) as i32
            ));
        }
    }

    /// Text of one grid row (history rows have negative `visible`), spacers
    /// skipped, trailing blanks kept so columns line up.
    fn row_chars(&self, visible: i32) -> Vec<(usize, char)> {
        let grid = self.term.grid();
        let row = &grid[alacritty_terminal::index::Line(visible)];
        let cols = self.size.cols as usize;
        let mut out = Vec::with_capacity(cols);
        for col in 0..cols {
            let cell = &row[alacritty_terminal::index::Column(col)];
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            out.push((col, cell.c));
        }
        out
    }

    /// Case-insensitive search through scrollback and screen, oldest first,
    /// at most `max` hits. Wrapped lines are not joined.
    pub fn search(&self, query: &str, max: usize) -> Vec<SearchHit> {
        let needle: Vec<char> = query.chars().flat_map(char::to_lowercase).collect();
        if needle.is_empty() || max == 0 {
            return Vec::new();
        }
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let rows = i64::from(self.size.rows);
        let mut hits = Vec::new();
        for visible in -history..rows {
            let chars = self.row_chars(visible as i32);
            let lower: Vec<char> = chars
                .iter()
                .map(|(_, c)| c.to_lowercase().next().unwrap_or(*c))
                .collect();
            let mut i = 0;
            while i + needle.len() <= lower.len() {
                if lower[i..i + needle.len()] == needle[..] {
                    let (start_col, _) = chars[i];
                    let (end_col, _) = chars[i + needle.len() - 1];
                    hits.push(SearchHit {
                        line: visible + history,
                        col: start_col as u32,
                        len: (end_col + 1 - start_col) as u32,
                    });
                    if hits.len() >= max {
                        return hits;
                    }
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
        }
        hits
    }

    /// The last `max_lines` lines of scrollback plus screen as plain text
    /// (`\r\n` separated, wrapped rows joined), for carrying a screen over
    /// into a reconnected session. Empty on the alternate screen.
    pub fn dump_text(&self, max_lines: usize) -> String {
        if self.mode().contains(TermMode::ALT_SCREEN) {
            return String::new();
        }
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let rows = i64::from(self.size.rows);
        let cols = self.size.cols as usize;
        let mut lines: Vec<String> = Vec::new();
        let mut carry = String::new();
        for visible in -history..rows {
            let text: String = self
                .row_chars(visible as i32)
                .into_iter()
                .map(|(_, c)| c)
                .collect();
            let wrapped = grid[alacritty_terminal::index::Line(visible as i32)]
                [alacritty_terminal::index::Column(cols - 1)]
            .flags
            .contains(Flags::WRAPLINE);
            carry.push_str(&text);
            if !wrapped {
                lines.push(std::mem::take(&mut carry).trim_end().to_string());
            }
        }
        if !carry.is_empty() {
            lines.push(carry.trim_end().to_string());
        }
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        let skip = lines.len().saturating_sub(max_lines);
        lines[skip..].join("\r\n")
    }

    /// Text between two scrollback-absolute positions (inclusive; line 0 is
    /// the oldest history row, columns 0-based), one `\n` per row with
    /// trailing blanks trimmed. Rows outside the kept history are skipped, so
    /// a selection made before the scrollback was trimmed still yields what
    /// is left of it.
    pub fn text_range(
        &self,
        start_line: i64,
        start_col: u32,
        end_line: i64,
        end_col: u32,
    ) -> String {
        let (start, end) = if (start_line, start_col) <= (end_line, end_col) {
            ((start_line, start_col), (end_line, end_col))
        } else {
            ((end_line, end_col), (start_line, start_col))
        };
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let rows = i64::from(self.size.rows);
        let last_col = self.size.cols.saturating_sub(1) as usize;
        let first = start.0.max(0);
        let last = end.0.min(history + rows - 1);
        let mut out = String::new();
        for line in first..=last {
            let from = if line == start.0 { start.1 as usize } else { 0 };
            let to = if line == end.0 {
                (end.1 as usize).min(last_col)
            } else {
                last_col
            };
            let text: String = self
                .row_chars((line - history) as i32)
                .into_iter()
                .filter(|(col, _)| (from..=to).contains(col))
                .map(|(_, c)| c)
                .collect();
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(text.trim_end());
        }
        out
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    /// Where the cursor is right now, in coordinates that survive the
    /// screen scrolling: `line` counts from the top of the scrollback.
    pub fn input_mark(&self) -> InputMark {
        let grid = self.term.grid();
        let cursor = grid.cursor.point;
        InputMark {
            line: grid.history_size() as i64 + i64::from(cursor.line.0),
            col: cursor.column.0,
        }
    }

    /// The screen text between `from` and the row of `until`: what the user
    /// typed at a shell prompt, as echoed by the remote (so edits,
    /// completions and no-echo passwords are reflected). On `until`'s row
    /// the text runs past `until.col` only while it is contiguous, so a
    /// late echo is picked up but a right-hand prompt is not. `None` on the
    /// alternate screen or when the span has scrolled out of the buffer.
    pub fn input_between(&self, from: &InputMark, until: &InputMark) -> Option<String> {
        self.input_span(from, until, true)
    }

    /// Like [`Self::input_between`], but the span stops at the cursor: for
    /// completing the line being typed, where text right of the cursor is
    /// not input (a zsh autosuggestion drawn ahead of it, the rest of a
    /// line being edited).
    pub fn input_before(&self, from: &InputMark, cursor: &InputMark) -> Option<String> {
        self.input_span(from, cursor, false)
    }

    /// Arrow presses (negative: left) that move the cursor to the cell at
    /// `row`/`col` of the shown frame, for tap-to-place on a command line.
    /// Only inside the input that started at `from`, up to the end of the
    /// text after the cursor; a tap anywhere else, on the alternate screen
    /// or while the application reads the mouse gives 0.
    pub fn cursor_steps(&self, from: &InputMark, row: i32, col: usize) -> i32 {
        if self
            .mode()
            .intersects(TermMode::ALT_SCREEN | TermMode::MOUSE_MODE)
        {
            return 0;
        }
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let rows = i64::from(self.size.rows);
        let cols = self.size.cols as usize;
        let cursor = self.input_mark();
        if cols == 0 || from.line > cursor.line || from.line < 0 {
            return 0;
        }
        let row_at = |abs: i64| {
            let visible = abs - history;
            (-history..rows)
                .contains(&visible)
                .then(|| &grid[alacritty_terminal::index::Line(visible as i32)])
        };
        let wraps = |abs: i64| {
            row_at(abs).is_some_and(|r| {
                r[alacritty_terminal::index::Column(cols - 1)]
                    .flags
                    .contains(Flags::WRAPLINE)
            })
        };
        // The input runs on through soft-wrapped rows after the cursor's.
        let mut last = cursor.line;
        while wraps(last) && row_at(last + 1).is_some() {
            last += 1;
        }
        let text_end = |abs: i64| {
            row_at(abs).map_or(0, |r| {
                (0..cols)
                    .rev()
                    .find(|&c| r[alacritty_terminal::index::Column(c)].c != ' ')
                    .map_or(0, |c| c + 1)
            })
        };
        let target_line = history + i64::from(row) - grid.display_offset() as i64;
        if target_line < from.line || target_line > last {
            return 0;
        }
        let mut target_col = col.min(cols);
        if target_line == from.line {
            target_col = target_col.max(from.col);
        }
        if target_line == last {
            let end = text_end(last).max(if last == cursor.line { cursor.col } else { 0 });
            target_col = target_col.min(end);
        }
        // Characters from the start of the input to a spot; wide characters
        // count once, rows ended by a real line break count their text and
        // the break.
        let index = |line: i64, col: usize| -> i64 {
            let mut n = 0i64;
            for abs in from.line..=line {
                let Some(r) = row_at(abs) else { return n };
                let start = if abs == from.line { from.col } else { 0 };
                let end = if abs == line {
                    col
                } else if wraps(abs) {
                    cols
                } else {
                    text_end(abs).max(start)
                };
                n += (start..end.min(cols))
                    .filter(|&c| {
                        !r[alacritty_terminal::index::Column(c)]
                            .flags
                            .contains(Flags::WIDE_CHAR_SPACER)
                    })
                    .count() as i64;
                if abs != line && !wraps(abs) {
                    n += 1;
                }
            }
            n
        };
        let steps = index(target_line, target_col) - index(cursor.line, cursor.col);
        steps.clamp(-4096, 4096) as i32
    }

    fn input_span(&self, from: &InputMark, until: &InputMark, past_until: bool) -> Option<String> {
        if self.mode().contains(TermMode::ALT_SCREEN) || until.line < from.line {
            return None;
        }
        let grid = self.term.grid();
        let history = grid.history_size() as i64;
        let rows = i64::from(self.size.rows);
        let cols = self.size.cols as usize;
        let mut out = String::new();
        for abs in from.line..=until.line {
            let visible = abs - history;
            if !(-history..rows).contains(&visible) {
                return None;
            }
            let row = &grid[alacritty_terminal::index::Line(visible as i32)];
            let start = if abs == from.line { from.col } else { 0 };
            let mut end = if abs == until.line {
                let mut end = until.col.min(cols);
                while past_until
                    && end < cols
                    && row[alacritty_terminal::index::Column(end)].c != ' '
                {
                    end += 1;
                }
                end
            } else {
                cols
            };
            end = end.max(start).min(cols);
            let mut text = String::new();
            for col in start..end {
                let cell = &row[alacritty_terminal::index::Column(col)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                text.push(cell.c);
            }
            let wrapped = row[alacritty_terminal::index::Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE);
            if abs == until.line || wrapped {
                out.push_str(&text);
            } else {
                out.push_str(text.trim_end());
                out.push('\n');
            }
        }
        Some(out.trim().to_string())
    }

    /// Text of the visible screen, one line per row (trailing blanks
    /// trimmed).
    pub fn visible_text(&self) -> Vec<String> {
        let content = self.term.renderable_content();
        let rows = self.size.rows as usize;
        let mut lines = vec![String::new(); rows];
        for cell in content.display_iter {
            let row = (cell.point.line.0 + content.display_offset as i32) as usize;
            if row >= rows || cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            lines[row].push(cell.c);
        }
        for l in &mut lines {
            let trimmed = l.trim_end().len();
            l.truncate(trimmed);
        }
        lines
    }

    fn resolve(&self, colors: &Colors, c: Color) -> u32 {
        match c {
            Color::Spec(rgb_) => rgb(rgb_),
            Color::Indexed(i) => colors[i as usize]
                .map(rgb)
                .unwrap_or_else(|| self.palette.indexed(i)),
            Color::Named(named) => colors[named]
                .map(rgb)
                .unwrap_or_else(|| self.palette.named(named)),
        }
    }

    /// Foreground, background (both `0xRRGGBB`, inverse and dim applied) and
    /// [`flag`] bits of one cell.
    fn cell_style(&self, colors: &Colors, cell: &Cell) -> (u32, u32, u8) {
        let f = cell.flags;
        let mut bits = 0u8;
        if f.intersects(Flags::BOLD) {
            bits |= flag::BOLD;
        }
        if f.intersects(Flags::ITALIC) {
            bits |= flag::ITALIC;
        }
        if f.intersects(Flags::ALL_UNDERLINES) {
            bits |= flag::UNDERLINE;
        }
        if f.contains(Flags::STRIKEOUT) {
            bits |= flag::STRIKEOUT;
        }
        if f.intersects(Flags::DIM) {
            bits |= flag::DIM;
        }
        if f.contains(Flags::WIDE_CHAR) {
            bits |= flag::WIDE;
        }
        if f.contains(Flags::WIDE_CHAR_SPACER) || f.contains(Flags::LEADING_WIDE_CHAR_SPACER) {
            bits |= flag::WIDE_SPACER;
        }
        if f.contains(Flags::HIDDEN) {
            bits |= flag::HIDDEN;
        }
        let (mut fg, mut bg) = (self.resolve(colors, cell.fg), self.resolve(colors, cell.bg));
        if f.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        if bits & flag::DIM != 0 {
            fg = dim(fg);
        }
        (fg, bg, bits)
    }

    /// Scrollback plus screen as coloured lines, oldest first, wrapped rows
    /// joined and trailing blanks dropped: a finished recording replayed for
    /// reading. The alternate screen (full-screen apps) is not part of it,
    /// as in a terminal's own scrollback.
    pub fn styled_lines(&self) -> Vec<StyledLine> {
        let grid = self.term.grid();
        let colors = self.term.colors();
        let history = grid.history_size() as i32;
        let rows = i32::from(self.size.rows);
        let cols = self.size.cols as usize;
        let mut lines: Vec<StyledLine> = Vec::new();
        let mut cur: Vec<StyledSpan> = Vec::new();
        for visible in -history..rows {
            let row = &grid[alacritty_terminal::index::Line(visible)];
            // Cells up to the last one that shows something, so trailing
            // blanks (and the padding of the screen's width) disappear.
            let used = (0..cols)
                .rev()
                .find(|&c| {
                    let cell = &row[alacritty_terminal::index::Column(c)];
                    let blank = cell.c == ' ' || cell.c == '\0';
                    !blank
                        || self.resolve(colors, cell.bg) != self.palette.background
                        || cell.flags.contains(Flags::INVERSE)
                })
                .map_or(0, |c| c + 1);
            for c in 0..used {
                let cell = &row[alacritty_terminal::index::Column(c)];
                let (fg, bg, bits) = self.cell_style(colors, cell);
                if bits & flag::WIDE_SPACER != 0 {
                    continue;
                }
                let ch = if bits & flag::HIDDEN != 0 || cell.c == '\0' {
                    ' '
                } else {
                    cell.c
                };
                // Wide/spacer bits say nothing about the look of a run.
                let style = bits & !(flag::WIDE | flag::WIDE_SPACER | flag::HIDDEN | flag::DIM);
                match cur.last_mut() {
                    Some(s) if s.fg == fg && s.bg == bg && s.flags == style => s.text.push(ch),
                    _ => cur.push(StyledSpan {
                        text: ch.to_string(),
                        fg,
                        bg,
                        flags: style,
                    }),
                }
            }
            let wrapped = row[alacritty_terminal::index::Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE);
            if !wrapped {
                lines.push(StyledLine {
                    spans: std::mem::take(&mut cur),
                });
            }
        }
        if !cur.is_empty() {
            lines.push(StyledLine { spans: cur });
        }
        while lines.last().is_some_and(|l| l.spans.is_empty()) {
            lines.pop();
        }
        lines
    }

    pub fn snapshot(&self) -> GridSnapshot {
        let cols = self.size.cols as usize;
        let rows = self.size.rows as usize;
        let n = cols * rows;
        let mut chars = vec![0u32; n];
        let mut fg = vec![self.palette.foreground; n];
        let mut bg = vec![self.palette.background; n];
        let mut flags = vec![0u8; n];
        // OSC 8 targets, 1-based so 0 means "no link"; the index rides in the top byte of `bg`.
        let mut links: Vec<String> = Vec::new();
        let mut link_ids: HashMap<String, u32> = HashMap::new();

        let content = self.term.renderable_content();
        let display_offset = content.display_offset;
        let colors = content.colors;

        for cell in content.display_iter {
            let row = cell.point.line.0 + display_offset as i32;
            if row < 0 || row as usize >= rows {
                continue;
            }
            let col = cell.point.column.0;
            if col >= cols {
                continue;
            }
            let idx = row as usize * cols + col;
            let (cfg, cbg, bits) = self.cell_style(colors, &cell);
            chars[idx] = if bits & flag::WIDE_SPACER != 0 {
                0
            } else {
                cell.c as u32
            };
            fg[idx] = cfg;
            let link = cell.hyperlink().and_then(|h| {
                let uri = h.uri();
                if uri.is_empty() {
                    return None;
                }
                if let Some(&id) = link_ids.get(uri) {
                    return Some(id);
                }
                if links.len() >= 255 {
                    return None;
                }
                links.push(uri.to_string());
                let id = links.len() as u32;
                link_ids.insert(uri.to_string(), id);
                Some(id)
            });
            bg[idx] = (cbg & 0x00FF_FFFF) | (link.unwrap_or(0) << 24);
            flags[idx] = bits;
        }

        let cursor_row = content.cursor.point.line.0 + display_offset as i32;
        let cursor_visible = (0..rows as i32).contains(&cursor_row);
        let cursor = if !cursor_visible {
            CursorStyle::Hidden
        } else {
            match content.cursor.shape {
                CursorShape::Block => CursorStyle::Block,
                CursorShape::Underline => CursorStyle::Underline,
                CursorShape::Beam => CursorStyle::Beam,
                CursorShape::HollowBlock => CursorStyle::HollowBlock,
                CursorShape::Hidden => CursorStyle::Hidden,
            }
        };
        let mode = content.mode;

        GridSnapshot {
            cols: self.size.cols,
            rows: self.size.rows,
            chars,
            fg,
            bg,
            flags,
            cursor_col: content.cursor.point.column.0.min(cols - 1) as u16,
            cursor_row: cursor_row.clamp(0, rows as i32 - 1) as u16,
            cursor,
            display_offset: display_offset as u32,
            history: self.term.grid().history_size() as u32,
            background: colors[NamedColor::Background]
                .map(rgb)
                .unwrap_or(self.palette.background),
            mouse_reporting: mode.intersects(TermMode::MOUSE_MODE),
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            links,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_keeps_colours_and_attributes() {
        let p = TerminalPalette::labterm_dark();
        let body = b"$ ls\r\n\x1b[1;34mdir\x1b[0m  \x1b[32mrun.sh\x1b[0m\r\n\x1b[38;2;1;2;3mrgb\x1b[0m\r\n";
        let lines = replay(body, 20, 5, p.clone());
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0].spans,
            vec![StyledSpan {
                text: "$ ls".into(),
                fg: p.foreground,
                bg: p.background,
                flags: 0,
            }]
        );
        let l1 = &lines[1].spans;
        assert_eq!(l1[0].text, "dir");
        assert_eq!(l1[0].fg, p.ansi[4]);
        assert_eq!(l1[0].flags, flag::BOLD);
        assert_eq!(l1[1].text, "  ");
        assert_eq!(l1[2].text, "run.sh");
        assert_eq!(l1[2].fg, p.ansi[2]);
        assert_eq!(lines[2].spans[0].fg, 0x010203);
    }

    #[test]
    fn replay_joins_wrapped_rows_and_keeps_scrollback() {
        let p = TerminalPalette::labterm_dark();
        let mut body = b"abcdefghij".to_vec();
        for i in 0..10 {
            body.extend_from_slice(format!("\r\nline {i}").as_bytes());
        }
        // A carriage-return redraw ends up as its final state.
        body.extend_from_slice(b"\r\n10%\r\x1b[K100%\r\n");
        let lines = replay(&body, 4, 3, p);
        let text: Vec<String> = lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.text.as_str()).collect())
            .collect();
        assert_eq!(text[0], "abcdefghij");
        assert_eq!(text[1], "line 0");
        assert_eq!(text[10], "line 9");
        assert_eq!(text.last().map(String::as_str), Some("100%"));
    }

    #[test]
    fn replay_drops_inverse_free_trailing_blanks_but_keeps_coloured_ones() {
        let p = TerminalPalette::labterm_dark();
        let lines = replay(b"a   \r\n\x1b[41m  \x1b[0m\r\n", 10, 4, p.clone());
        assert_eq!(lines[0].spans.len(), 1);
        assert_eq!(lines[0].spans[0].text, "a");
        assert_eq!(lines[1].spans[0].text, "  ");
        assert_eq!(lines[1].spans[0].bg, p.ansi[1]);
    }

    #[test]
    fn search_and_dump() {
        let (mut e, _rx) = Emulator::new(20, 3, 100, TerminalPalette::labterm_dark());
        e.feed(b"alpha Beta\r\ngamma\r\nbeta again\r\nlast\r\n");
        let hits = e.search("beta", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!((hits[0].col, hits[0].len), (6, 4));
        assert!(hits[0].line < hits[1].line);
        assert!(e.search("", 10).is_empty());
        let dump = e.dump_text(100);
        assert_eq!(dump, "alpha Beta\r\ngamma\r\nbeta again\r\nlast");
        assert_eq!(e.dump_text(2), "beta again\r\nlast");
        e.scroll_to_line(0);
        assert!(e.snapshot().display_offset > 0);
        e.scroll_to_bottom();
        assert_eq!(e.snapshot().display_offset, 0);
    }

    fn emu() -> (Emulator, mpsc::UnboundedReceiver<TermSignal>) {
        Emulator::new(20, 5, 100, TerminalPalette::labterm_dark())
    }

    #[test]
    fn cursor_steps_stay_inside_the_command_line() {
        let (mut e, _rx) = emu();
        e.feed(b"out\r\n$ ");
        let from = e.input_mark();
        e.feed(b"git status");
        // Cursor at the end (row 1, col 12); tap on `s` of status (col 6).
        assert_eq!(e.cursor_steps(&from, 1, 6), -6);
        // On the prompt itself: as far left as the input goes.
        assert_eq!(e.cursor_steps(&from, 1, 0), -10);
        // Right of the text: the end, which is where the cursor is.
        assert_eq!(e.cursor_steps(&from, 1, 18), 0);
        // Output above the prompt and blank rows below: nothing.
        assert_eq!(e.cursor_steps(&from, 0, 1), 0);
        assert_eq!(e.cursor_steps(&from, 3, 1), 0);
        // Cursor moved left (shell echoes ESC[D): tapping right goes back.
        e.feed(b"\x1b[6D");
        assert_eq!(e.cursor_steps(&from, 1, 18), 6);
        assert_eq!(e.cursor_steps(&from, 1, 8), 2);
    }

    #[test]
    fn cursor_steps_follow_wrapped_input() {
        let (mut e, _rx) = emu();
        e.feed(b"$ ");
        let from = e.input_mark();
        // 25 characters on a 20 column screen: wraps after 18.
        e.feed(b"echo abcdefghijklmnopqrst");
        assert_eq!(e.input_mark().line, from.line + 1);
        // Tap at the start of the second row: 18 characters in, cursor at 25.
        assert_eq!(e.cursor_steps(&from, 1, 0), -7);
        // Back on the first row, at `a` (col 7, 5 characters in).
        assert_eq!(e.cursor_steps(&from, 0, 7), -20);
    }

    #[test]
    fn cursor_steps_off_in_full_screen_apps() {
        let (mut e, _rx) = emu();
        e.feed(b"$ ");
        let from = e.input_mark();
        e.feed(b"vim x");
        e.feed(b"\x1b[?1049h");
        assert_eq!(e.cursor_steps(&from, 0, 0), 0);
        e.feed(b"\x1b[?1049l\x1b[?1000h");
        assert_eq!(e.cursor_steps(&from, 0, 2), 0);
    }

    #[test]
    fn input_between_reads_the_echoed_command() {
        let (mut e, _rx) = emu();
        e.feed(b"$ ");
        let from = e.input_mark();
        e.feed(b"ls -la");
        let until = e.input_mark();
        assert_eq!(e.input_between(&from, &until).as_deref(), Some("ls -la"));
        // Late echo past `until.col` is picked up while contiguous.
        e.feed(b"h");
        assert_eq!(e.input_between(&from, &until).as_deref(), Some("ls -lah"));
        // A right-hand prompt is separated by blanks and stays out.
        e.feed(b"   12:00");
        assert_eq!(e.input_between(&from, &until).as_deref(), Some("ls -lah"));
        // Output after Enter is on other rows and not part of the command.
        e.feed(b"\r\ntotal 0\r\n$ ");
        assert_eq!(e.input_between(&from, &until).as_deref(), Some("ls -lah"));
    }

    #[test]
    fn input_between_follows_wrapped_and_scrolled_lines() {
        let (mut e, _rx) = emu();
        e.feed(b"$ ");
        let from = e.input_mark();
        e.feed(b"echo aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let until = e.input_mark();
        assert_eq!(
            e.input_between(&from, &until).as_deref(),
            Some("echo aaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        // Scroll the command into the history: absolute coordinates hold.
        for _ in 0..8 {
            e.feed(b"\r\nline");
        }
        assert_eq!(
            e.input_between(&from, &until).as_deref(),
            Some("echo aaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn input_before_stops_at_the_cursor() {
        let (mut e, _rx) = emu();
        e.feed(b"$ ");
        let from = e.input_mark();
        // zsh-autosuggestions draws the rest of a history line right after
        // the cursor and moves back: none of it has been typed.
        e.feed(b"git co\x1b[s");
        e.feed(b"mmit -m\x1b[u");
        let cursor = e.input_mark();
        assert_eq!(e.input_before(&from, &cursor).as_deref(), Some("git co"));
        assert_eq!(
            e.input_between(&from, &cursor).as_deref(),
            Some("git commit")
        );
    }

    #[test]
    fn input_between_is_empty_when_nothing_was_echoed() {
        let (mut e, _rx) = emu();
        e.feed(b"Password: ");
        let from = e.input_mark();
        let until = e.input_mark();
        assert_eq!(e.input_between(&from, &until).as_deref(), Some(""));
        e.feed(b"\x1b[?1049h");
        assert!(e.input_between(&from, &until).is_none());
    }

    #[test]
    fn plain_text_lands_in_cells() {
        let (mut e, _rx) = emu();
        e.feed(b"hello\r\nworld");
        let s = e.snapshot();
        assert_eq!(s.cols, 20);
        assert_eq!(s.rows, 5);
        let row0: String = s.chars[..5]
            .iter()
            .map(|&c| char::from_u32(c).unwrap())
            .collect();
        assert_eq!(row0, "hello");
        assert_eq!(e.visible_text()[1], "world");
        assert_eq!((s.cursor_col, s.cursor_row), (5, 1));
        assert_eq!(s.cursor, CursorStyle::Block);
    }

    #[test]
    fn sgr_colours_and_attributes_resolve() {
        let (mut e, _rx) = emu();
        e.feed(b"\x1b[1;31mR\x1b[0m\x1b[7mI\x1b[0m\x1b[38;2;1;2;3mT");
        let s = e.snapshot();
        assert_eq!(s.flags[0] & flag::BOLD, flag::BOLD);
        assert_eq!(s.fg[0], TerminalPalette::labterm_dark().ansi[1]);
        // Inverse swaps fg/bg.
        assert_eq!(s.fg[1], TerminalPalette::labterm_dark().background);
        assert_eq!(s.bg[1], TerminalPalette::labterm_dark().foreground);
        assert_eq!(s.fg[2], 0x010203);
    }

    #[test]
    fn wide_chars_take_two_cells() {
        let (mut e, _rx) = emu();
        e.feed("日本".as_bytes());
        let s = e.snapshot();
        assert_eq!(s.chars[0], '日' as u32);
        assert_eq!(s.flags[0] & flag::WIDE, flag::WIDE);
        assert_eq!(s.chars[1], 0);
        assert_eq!(s.flags[1] & flag::WIDE_SPACER, flag::WIDE_SPACER);
        assert_eq!(s.chars[2], '本' as u32);
    }

    #[test]
    fn scrollback_and_display_offset() {
        let (mut e, _rx) = emu();
        for i in 0..12 {
            e.feed(format!("line{i}\r\n").as_bytes());
        }
        let s = e.snapshot();
        assert!(s.history >= 7);
        assert_eq!(s.display_offset, 0);
        e.scroll(3);
        let s = e.snapshot();
        assert_eq!(s.display_offset, 3);
        assert_eq!(e.visible_text()[0], "line5");
        e.scroll_to_bottom();
        assert_eq!(e.snapshot().display_offset, 0);
    }

    #[test]
    fn text_range_spans_scrollback() {
        let (mut e, _rx) = emu();
        for i in 0..12 {
            e.feed(format!("line{i}\r\n").as_bytes());
        }
        let history = e.snapshot().history as i64;
        // From the middle of the oldest kept row to the first visible row.
        let text = e.text_range(0, 2, history, 4);
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines.len() as i64, history + 1);
        assert!(lines[0].starts_with("ne"), "{text}");
        assert_eq!(lines.last().unwrap().len(), 5);
        // Reversed ends and rows before the history start are tolerated.
        assert_eq!(e.text_range(history, 4, 0, 2), text);
        assert_eq!(e.text_range(-5, 0, -1, 3), "");
    }

    #[test]
    fn resize_keeps_content_and_reports_size() {
        let (mut e, _rx) = emu();
        e.feed(b"abc");
        e.resize(40, 10);
        let s = e.snapshot();
        assert_eq!((s.cols, s.rows), (40, 10));
        assert_eq!(s.chars.len(), 400);
        assert_eq!(e.visible_text()[0], "abc");
    }

    #[test]
    fn device_attributes_reply_goes_back_to_pty() {
        let (mut e, mut rx) = emu();
        e.feed(b"\x1b[c");
        match rx.try_recv() {
            Ok(TermSignal::PtyWrite(bytes)) => assert!(bytes.starts_with(b"\x1b[?")),
            other => panic!("expected DA reply, got {other:?}"),
        }
    }

    #[test]
    fn title_and_bell_signals() {
        let (mut e, mut rx) = emu();
        e.feed(b"\x1b]0;my title\x07\x07");
        match rx.try_recv() {
            Ok(TermSignal::Title(Some(t))) => assert_eq!(t, "my title"),
            other => panic!("expected title, got {other:?}"),
        }
        assert!(matches!(rx.try_recv(), Ok(TermSignal::Bell)));
    }

    #[test]
    fn modes_are_reported() {
        let (mut e, _rx) = emu();
        e.feed(b"\x1b[?1049h\x1b[?2004h\x1b[?1000h\x1b[?1h");
        let s = e.snapshot();
        assert!(s.alt_screen);
        assert!(s.bracketed_paste);
        assert!(s.mouse_reporting);
        assert!(s.app_cursor);
    }

    #[test]
    fn osc8_links_are_indexed_in_bg() {
        let (mut e, _rx) = emu();
        e.feed(b"\x1b]8;;https://example.com\x1b\\ab\x1b]8;;\x1b\\c\x1b]8;;mailto:x@y\x07d\x1b]8;;\x07");
        let s = e.snapshot();
        assert_eq!(
            s.links,
            vec!["https://example.com".to_string(), "mailto:x@y".to_string()]
        );
        assert_eq!(s.bg[0] >> 24, 1);
        assert_eq!(s.bg[1] >> 24, 1);
        assert_eq!(s.bg[2] >> 24, 0);
        assert_eq!(s.bg[3] >> 24, 2);
        assert_eq!(
            s.bg[0] & 0x00FF_FFFF,
            TerminalPalette::labterm_dark().background
        );
        let f = s.pack();
        let word = |i: usize| u32::from_le_bytes(f.cells[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(word(2) >> 24, 1);
        assert_eq!(f.links.len(), 2);
    }

    #[test]
    fn packed_frame_round_trips_cells() {
        let (mut e, _rx) = emu();
        e.feed(b"\x1b[1;31mR\x1b[0mx");
        let f = e.snapshot().pack();
        assert_eq!(f.cells.len(), 20 * 5 * CELL_BYTES);
        let word = |i: usize| u32::from_le_bytes(f.cells[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(word(0), 'R' as u32);
        assert_eq!(word(1) >> 24, flag::BOLD as u32);
        assert_eq!(word(1) & 0xFF_FFFF, TerminalPalette::labterm_dark().ansi[1]);
        assert_eq!(word(2), TerminalPalette::labterm_dark().background);
        assert_eq!(word(3), 'x' as u32);
        assert_eq!(word(4) >> 24, 0);
        assert_eq!((f.cursor_col, f.cursor_row), (2, 0));
    }

    #[test]
    fn indexed_palette_cube_and_greys() {
        let p = TerminalPalette::labterm_dark();
        assert_eq!(p.indexed(16), 0x000000);
        assert_eq!(p.indexed(231), 0xFFFFFF);
        assert_eq!(p.indexed(232), 0x080808);
        assert_eq!(p.indexed(255), 0xEEEEEE);
        assert_eq!(p.indexed(9), p.ansi[9]);
    }
}
