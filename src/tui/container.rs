//! Tools for putting text into an area (mainly useful when combined with a
//! Box).

use crate::mc;

use super::{chunked_line::ChunkedLine, filter_style_escape_sequences, Area, Line, LineBuffer};

pub enum WrappingMode {
    Truncate,
    Wrap,
}

// We store the data here, thus allowing us to later implement things like
// scrolling (fr the data we still have).
/// Invariant: buf_head <= pos <= buf_tail
/// Invariant: buf contains all lines in the range buf_head..=buf_tail in the
/// correct order.
pub struct Container {
    pub area: Area,
    pub mode: WrappingMode,

    /// First line to be displayed
    pos: usize,
    chunk_index: usize, // Allow the first line to start in-between line beginnings.

    // List of currently displayed/cached lines (and some extra)
    buf: LineBuffer<ChunkedLine>,
}

// TODO: Keep buffer size in check when appending lines.
impl Container {
    pub fn new(area: Area) -> Self {
        Self {
            area,
            mode: WrappingMode::Wrap,
            pos: 0,
            chunk_index: 0,
            buf: LineBuffer::new(),
        }
    }

    /// Note: This does not print/draw anything
    ///
    /// Note: This does not move the position such that the currently selected
    /// line (that concept doesn't exist here, at least not yet) stays
    /// on-screen. The first line will stay the first line.
    ///
    /// Note: This does not reduce the buffer size when the window size changes.
    /// Which shouldn't be an issue, as the buffer size is only a rough limit
    /// that should be larger than the actual window size.
    pub fn resize(&mut self, area: Area) {
        self.area = area;

        // Resize all the cached lines
        let max_len = self.max_len();
        let start_col = self.start_col();
        for line in &mut self.buf {
            line.resize(max_len, start_col);
        }
    }

    fn max_len(&self) -> usize {
        self.area.w.into()
    }
    fn start_col(&self) -> usize {
        self.area.left().into()
    }
    fn max_buf_size(&self) -> usize {
        2 * (self.area.h as usize)
    }

    // TODO: Remove from the front if it gets too large.
    pub fn append_line(&mut self, line: Line) {
        // Pre-compute how/where the line is split, thus making draws
        // (probably?) faster, as long as the window size doesn't change too
        // often and we draw the lines more than once (if the latter isn't the
        // case the output won't really be readable and should be filtered or
        // paused regardless). When not using line wrapping this is an overhead
        // that isn't needed, so in theory it could be disabled in that case
        // (though that would mean computing it when switching between wrapping
        // and truncating and adds extra complexity).
        let line = ChunkedLine::new(line, self.max_len(), self.start_col());
        if self.buf.len() >= self.max_buf_size() {
            self.buf.pop_front();
        }
        self.buf.push_back(line);
    }

    // Fill up the missing linies (append and prepend)
    // pub fn append_missing(&mut self, get_line: impl Fn(usize) -> Option<Line>) {
    //     while self.buf_tail < self.pos + self.area.h as usize {
    //         match get_line(self.buf_tail + 1 as usize) {
    //             Some(line) => {
    //                 self.buf.push_back(line);
    //                 self.buf_tail += 1;
    //             }
    //             None => return,
    //         }
    //     }
    // }

    fn calculate_pos_wrapping(&mut self) {
        // TODO: We want to show the complete last line at the bottom, if it
        // doesn't fit: show the start of this line.
        let mut remaining: usize = self.area.h.into();
        let mut pos = self.buf.tail_idx();
        while pos > self.buf.head_idx() && remaining > 0 {
            pos -= 1;
            let len = self.buf[pos].chunk_count();
            if remaining <= len {
                self.pos = pos;
                self.chunk_index = len - remaining;
                return;
            }
            remaining -= len;
        }
        self.pos = pos;
        self.chunk_index = 0;
    }

    // Move the cursor the minimal distance forward such that the last line is
    // visible.
    // TODO: This should also work in the other direction.
    // TODO: We may want to change this such that the fist line is not always
    // printed completely. At the moment the last line can jump around quite a
    // bit, just so the first line is completely on-screen. Additionally, that
    // would allow printing something more useful if one line fills the entire
    // screen/box.
    pub fn show_last_line(&mut self) {
        match self.mode {
            WrappingMode::Truncate => {
                self.pos = self.buf.tail_idx().saturating_sub(self.area.h as usize);
                self.chunk_index = 0;
            }
            WrappingMode::Wrap => self.calculate_pos_wrapping(),
        }
    }

    /// Draw the entire thing
    // TODO: At the moment this only supports truncating behavior, not wrapping.
    // TODO: Cleanup previous lines or require + document that the caller should
    // do that using a complete redraw/cleanup of the previous frame.
    pub fn draw(&self, highlighted_line: Option<usize>) {
        let mut i = 0;
        // Print all lines in the buffer
        for line in self.buf.range(self.pos..) {
            // Stop when we reached the end, truncating the last line if needed.
            if i + self.area.top() > self.area.bot() {
                return;
            }
            let highlight = match highlighted_line {
                Some(nr) => self.pos + i as usize == nr,
                None => false,
            };
            // TODO: Enable wrapping based on boolean.
            match self.mode {
                WrappingMode::Truncate => {
                    let (s, visible_len) = line.at(0);
                    self.print_line(self.area.top() + i, "", 0, true); // TODO: Remove
                    self.print_line(
                        self.area.top() + i,
                        s,
                        visible_len,
                        line.highlight || highlight,
                    );
                    i += 1;
                }
                WrappingMode::Wrap => {
                    // Make sure to print the style escape sequences, otherwise
                    // the incomplete lines will have the wrong style.
                    let start_chunk_index = if i == 0 {
                        let style_codes =
                            filter_style_escape_sequences(line.chunk_range(0..self.chunk_index))
                                .expect("escape sequences not to cross chunk borders");
                        print!("{}", style_codes);
                        self.chunk_index
                    } else {
                        0
                    };
                    // We currently don't have the Iterator trait implemented
                    // for this, and we cannot use the existing one because it
                    // doesn't give us visible_len.
                    for chunk_index in start_chunk_index..line.chunk_count() {
                        let (s, visible_len) = line.at(chunk_index);
                        self.print_line(
                            self.area.top() + i,
                            s,
                            visible_len,
                            line.highlight || highlight,
                        );
                        i += 1;

                        // Stop when we reached the end, truncating the last line if needed.
                        if i + self.area.top() > self.area.bot() {
                            return;
                        }
                    }
                }
            }
        }

        // Clear the remaining lines, we don't have data for them. These can be
        // filled with old data if the window size changed or the position is
        // moved towards the end.
        while i + self.area.top() <= self.area.bot() {
            self.print_line(self.area.top() + i, "", 0, false);
            i += 1;
        }
    }

    // TODO: For now we always truncate, but we probably want to allow wrapping
    // behavior, too if desired.
    fn print_line(&self, x: u16, s: &str, visible_len: usize, highlight: bool) {
        // TODO: This can (probably) result in wrong output if the line ends with a tab.
        let adjusted_width = ((self.area.w as usize) + s.len()).saturating_sub(visible_len);
        print!(
            "{}{}{: <w$}{}", //
            mc!(x, self.area.left()),
            if highlight { "\x1b[44m" } else { "" },
            s,
            if highlight { "\x1b[0m" } else { "" },
            w = adjusted_width,
        );
    }
}
