//! In-memory terminal screen model.
//!
//! The model owns a `rows x cols` character grid, a cursor, a bounded
//! scrollback ring and just enough ANSI parsing to keep SGR escapes out of the
//! visible text and to track the common attributes.
//!
//! Layout is deliberately simple: one `char` per cell. Wide characters are
//! counted as one cell, which is enough for the kernel console and tests.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Tab stop spacing.
pub const TAB_STOP: usize = 8;

/// Upper bound on the grid size, to keep `new` from attempting absurd
/// allocations on bad input.
pub const MAX_CELLS: usize = 1 << 20;

/// Maximum number of SGR parameters kept per escape sequence.
const MAX_SGR_PARAMS: usize = 8;

/// Basic ANSI colour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AnsiColor {
    #[default]
    Default,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
}

impl AnsiColor {
    const fn basic(index: u16, bright: bool) -> Self {
        match (index, bright) {
            (0, false) => Self::Black,
            (1, false) => Self::Red,
            (2, false) => Self::Green,
            (3, false) => Self::Yellow,
            (4, false) => Self::Blue,
            (5, false) => Self::Magenta,
            (6, false) => Self::Cyan,
            (7, false) => Self::White,
            (0, true) => Self::BrightBlack,
            (1, true) => Self::BrightRed,
            (2, true) => Self::BrightGreen,
            (3, true) => Self::BrightYellow,
            (4, true) => Self::BrightBlue,
            (5, true) => Self::BrightMagenta,
            (6, true) => Self::BrightCyan,
            (7, true) => Self::BrightWhite,
            _ => Self::Default,
        }
    }
}

/// Current SGR attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sgr {
    pub bold: bool,
    pub dim: bool,
    pub reverse: bool,
    pub fg: AnsiColor,
    pub bg: AnsiColor,
}

/// Errors from constructing a [`Terminal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermError {
    /// `rows` is zero.
    ZeroRows,
    /// `cols` is zero.
    ZeroColumns,
    /// `rows * cols` exceeds [`MAX_CELLS`] or overflows.
    TooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    Csi,
}

/// A terminal screen.
#[derive(Debug)]
pub struct Terminal {
    rows: usize,
    cols: usize,
    grid: Vec<Vec<char>>,
    cursor_row: usize,
    cursor_col: usize,
    wrap_pending: bool,
    sgr: Sgr,
    scrollback: VecDeque<Vec<char>>,
    scrollback_limit: usize,
    parser_state: ParserState,
    csi_params: [u16; MAX_SGR_PARAMS],
    csi_len: usize,
    csi_value: u16,
    csi_has_value: bool,
}

impl Terminal {
    /// Create a terminal with `rows` and `cols` and a bounded scrollback.
    pub fn new(rows: usize, cols: usize, scrollback_limit: usize) -> Result<Self, TermError> {
        if rows == 0 {
            return Err(TermError::ZeroRows);
        }
        if cols == 0 {
            return Err(TermError::ZeroColumns);
        }
        let cells = rows.checked_mul(cols).ok_or(TermError::TooLarge)?;
        if cells > MAX_CELLS {
            return Err(TermError::TooLarge);
        }

        Ok(Self {
            rows,
            cols,
            grid: vec![vec![' '; cols]; rows],
            cursor_row: 0,
            cursor_col: 0,
            wrap_pending: false,
            sgr: Sgr::default(),
            scrollback: VecDeque::new(),
            scrollback_limit,
            parser_state: ParserState::Ground,
            csi_params: [0; MAX_SGR_PARAMS],
            csi_len: 0,
            csi_value: 0,
            csi_has_value: false,
        })
    }

    /// Number of rows.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Number of columns.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Cursor position as `(row, col)`.
    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_row, self.cursor_col)
    }

    /// Whether the cursor is parked on the last column waiting for the next
    /// character before wrapping.
    pub fn wrap_pending(&self) -> bool {
        self.wrap_pending
    }

    /// Current SGR attributes.
    pub fn sgr(&self) -> Sgr {
        self.sgr
    }

    /// Cells of `row`, if in range.
    pub fn line(&self, row: usize) -> Option<&[char]> {
        self.grid.get(row).map(Vec::as_slice)
    }

    /// `row` rendered as a `String` (trailing spaces included).
    pub fn row_text(&self, row: usize) -> Option<String> {
        self.grid.get(row).map(|line| line.iter().collect())
    }

    /// Number of lines currently held in scrollback.
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// A scrollback line, oldest first.
    pub fn scrollback_line(&self, index: usize) -> Option<&[char]> {
        self.scrollback.get(index).map(Vec::as_slice)
    }

    /// Iterate scrollback lines, oldest first.
    pub fn scrollback_lines(&self) -> impl Iterator<Item = &[char]> {
        self.scrollback.iter().map(Vec::as_slice)
    }

    /// Feed a string, honouring control characters and SGR escapes.
    pub fn write_str(&mut self, input: &str) {
        for c in input.chars() {
            self.put_char(c);
        }
    }

    /// Feed a single character.
    pub fn put_char(&mut self, c: char) {
        match self.parser_state {
            ParserState::Ground => self.put_ground(c),
            ParserState::Escape => {
                if c == '[' {
                    self.csi_len = 0;
                    self.csi_value = 0;
                    self.csi_has_value = false;
                    self.parser_state = ParserState::Csi;
                } else {
                    self.parser_state = ParserState::Ground;
                }
            }
            ParserState::Csi => self.feed_csi(c),
        }
    }

    fn put_ground(&mut self, c: char) {
        match c {
            '\x1b' => self.parser_state = ParserState::Escape,
            '\n' => {
                self.wrap_pending = false;
                self.cursor_col = 0;
                self.line_feed();
            }
            '\r' => {
                self.wrap_pending = false;
                self.cursor_col = 0;
            }
            '\x08' => {
                self.wrap_pending = false;
                self.cursor_col = self.cursor_col.saturating_sub(1);
            }
            '\t' => {
                self.wrap_if_pending();
                let spaces = TAB_STOP - (self.cursor_col % TAB_STOP);
                for _ in 0..spaces {
                    self.put_printable(' ');
                }
            }
            c if c.is_control() => {}
            c => self.put_printable(c),
        }
    }

    fn put_printable(&mut self, c: char) {
        self.wrap_if_pending();

        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.line_feed();
        }

        if let Some(cell) = self
            .grid
            .get_mut(self.cursor_row)
            .and_then(|row| row.get_mut(self.cursor_col))
        {
            *cell = c;
        }

        self.cursor_col += 1;
        if self.cursor_col >= self.cols {
            self.cursor_col = self.cols - 1;
            self.wrap_pending = true;
        }
    }

    fn wrap_if_pending(&mut self) {
        if self.wrap_pending {
            self.wrap_pending = false;
            self.cursor_col = 0;
            self.line_feed();
        }
    }

    fn line_feed(&mut self) {
        if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        } else {
            self.scroll_up();
        }
    }

    fn scroll_up(&mut self) {
        if self.rows == 0 {
            return;
        }

        if self.scrollback_limit > 0 && !self.grid.is_empty() {
            let top = self.grid[0].clone();
            if self.scrollback.len() >= self.scrollback_limit {
                self.scrollback.pop_front();
            }
            self.scrollback.push_back(top);
        }

        if !self.grid.is_empty() {
            self.grid.remove(0);
        }
        self.grid.push(vec![' '; self.cols]);
        self.cursor_row = self.rows - 1;
    }

    fn feed_csi(&mut self, c: char) {
        if c.is_ascii_digit() {
            self.csi_has_value = true;
            self.csi_value = self
                .csi_value
                .saturating_mul(10)
                .saturating_add((c as u8 - b'0') as u16);
            return;
        }

        if c == ';' || c == ':' {
            self.finish_csi_param();
            return;
        }

        let code = c as u32;
        if (0x40..=0x7e).contains(&code) {
            if self.csi_has_value || self.csi_len > 0 {
                self.finish_csi_param();
            }
            if c == 'm' {
                self.apply_sgr();
            }
            self.parser_state = ParserState::Ground;
            return;
        }

        // Malformed or private sequence: drop it without rendering anything.
        self.parser_state = ParserState::Ground;
    }

    fn finish_csi_param(&mut self) {
        let value = if self.csi_has_value {
            self.csi_value
        } else {
            0
        };
        if self.csi_len < self.csi_params.len() {
            self.csi_params[self.csi_len] = value;
            self.csi_len += 1;
        }
        self.csi_value = 0;
        self.csi_has_value = false;
    }

    fn apply_sgr(&mut self) {
        if self.csi_len == 0 {
            self.sgr = Sgr::default();
            return;
        }

        let params = self.csi_params;
        let len = self.csi_len;
        let mut index = 0;
        while index < len {
            let param = params[index];
            match param {
                0 => self.sgr = Sgr::default(),
                1 => self.sgr.bold = true,
                2 => self.sgr.dim = true,
                7 => self.sgr.reverse = true,
                21 | 22 => {
                    self.sgr.bold = false;
                    self.sgr.dim = false;
                }
                27 => self.sgr.reverse = false,
                30..=37 => self.sgr.fg = AnsiColor::basic(param - 30, false),
                39 => self.sgr.fg = AnsiColor::Default,
                40..=47 => self.sgr.bg = AnsiColor::basic(param - 40, false),
                49 => self.sgr.bg = AnsiColor::Default,
                90..=97 => self.sgr.fg = AnsiColor::basic(param - 90, true),
                100..=107 => self.sgr.bg = AnsiColor::basic(param - 100, true),
                38 | 48 => {
                    // Extended colour payload: skip `5;n` or `2;r;g;b`.
                    match params.get(index + 1).copied() {
                        Some(5) => index += 2,
                        Some(2) => index += 4,
                        _ => index += 1,
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn text(term: &Terminal, row: usize) -> String {
        term.row_text(row).expect("row")
    }

    #[test]
    fn rejects_invalid_geometry() {
        assert_eq!(Terminal::new(0, 80, 10).unwrap_err(), TermError::ZeroRows);
        assert_eq!(
            Terminal::new(24, 0, 10).unwrap_err(),
            TermError::ZeroColumns
        );
        assert_eq!(
            Terminal::new(usize::MAX, 2, 0).unwrap_err(),
            TermError::TooLarge
        );
    }

    #[test]
    fn writes_and_wraps_at_column_limit() {
        let mut term = Terminal::new(2, 4, 10).expect("terminal");
        term.write_str("abcdef");
        assert_eq!(text(&term, 0), "abcd");
        assert_eq!(text(&term, 1), "ef  ");
        assert_eq!(term.cursor(), (1, 2));
        assert!(!term.wrap_pending());
    }

    #[test]
    fn parks_cursor_before_wrapping() {
        let mut term = Terminal::new(2, 4, 10).expect("terminal");
        term.write_str("abcd");
        assert!(term.wrap_pending());
        assert_eq!(term.cursor(), (0, 3));
        term.write_str("e");
        assert_eq!(text(&term, 0), "abcd");
        assert_eq!(text(&term, 1), "e   ");
    }

    #[test]
    fn newline_moves_to_next_row() {
        let mut term = Terminal::new(2, 4, 10).expect("terminal");
        term.write_str("ab\ncd");
        assert_eq!(text(&term, 0), "ab  ");
        assert_eq!(text(&term, 1), "cd  ");
        assert_eq!(term.cursor(), (1, 2));
    }

    #[test]
    fn scrolls_into_bounded_scrollback() {
        let mut term = Terminal::new(2, 4, 2).expect("terminal");
        term.write_str("abcd\nefgh\nijkl\n");
        assert_eq!(text(&term, 0), "ijkl");
        assert_eq!(text(&term, 1), "    ");
        assert_eq!(term.scrollback_len(), 2);
        let lines: Vec<String> = term
            .scrollback_lines()
            .map(|line| line.iter().collect())
            .collect();
        assert_eq!(lines, ["abcd", "efgh"]);
    }

    #[test]
    fn scrollback_ring_drops_oldest() {
        let mut term = Terminal::new(1, 2, 2).expect("terminal");
        term.write_str("aa\nbb\ncc\n");
        assert_eq!(term.scrollback_len(), 2);
        let first: String = term.scrollback_line(0).expect("line").iter().collect();
        let second: String = term.scrollback_line(1).expect("line").iter().collect();
        assert_eq!(first, "bb");
        assert_eq!(second, "cc");
    }

    #[test]
    fn sgr_attributes_are_tracked_and_not_rendered() {
        let mut term = Terminal::new(2, 8, 0).expect("terminal");
        term.write_str("\x1b[1;31mhi\x1b[0m");
        assert_eq!(text(&term, 0), "hi      ");
        assert!(!term.sgr().bold);
        assert_eq!(term.sgr(), Sgr::default());

        term.write_str("\x1b[1;32;44m");
        let sgr = term.sgr();
        assert!(sgr.bold);
        assert_eq!(sgr.fg, AnsiColor::Green);
        assert_eq!(sgr.bg, AnsiColor::Blue);
    }

    #[test]
    fn unknown_escapes_are_dropped() {
        let mut term = Terminal::new(1, 8, 0).expect("terminal");
        term.write_str("a\x1b[2Jb");
        assert_eq!(text(&term, 0), "ab      ");
    }

    #[test]
    fn tab_and_carriage_return() {
        let mut term = Terminal::new(2, 10, 0).expect("terminal");
        term.write_str("ab\tc");
        assert_eq!(text(&term, 0), "ab      c ");
        term.write_str("\rxy");
        assert_eq!(text(&term, 0), "xy      c ");
    }
}
