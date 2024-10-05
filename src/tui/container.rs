//! Tools for putting text into an area (mainly useful when combined with a
//! Box).

use std::collections::VecDeque;

use crate::{
    mc,
    tui::{split_at_visible, truncate_visible},
};

use super::Area;

// We store the data here, thus allowing us to later implement things like
// scrolling (fr the data we still have).
/// Invariant: buf_head <= pos <= buf_tail
/// Invariant: buf contains all lines in the range buf_head..=buf_tail in the
/// correct order.
pub struct Container {
    pub area: Area,
    /// First line to be displayed
    pos: usize,
    // List of currently displayed/cached lines (we often have to append/pop, so
    // this makes more sense than a Vec). Our buf contains all lines in a range,
    // but the VecDeque doesn't give us access to its head value, so we have to
    // store it ourselves.
    buf_head: usize,
    buf_tail: usize,
    buf: VecDeque<Line>,
}

pub struct Line {
    pub data: String,
    pub highlight: bool,
}

// TODO: Keep buffer size in check when appending lines.
impl Container {
    pub fn new(area: Area) -> Self {
        Self {
            area,
            pos: 0,
            buf_head: 0,
            buf_tail: 0,
            buf: VecDeque::default(),
        }
    }

    /// Note: This does not print
    pub fn resize(&mut self, area: Area) {
        self.area = area;
    }

    // TODO: Remove from the front if it gets too large.
    pub fn append_line(&mut self, line: Line) {
        self.buf.push_back(line);
        self.buf_tail += 1;
    }

    // Fill up the missing linies (append and prepend)
    pub fn append_missing(&mut self, get_line: impl Fn(usize) -> Option<Line>) {
        while self.buf_tail < self.pos + self.area.h as usize {
            match get_line(self.buf_tail + 1 as usize) {
                Some(line) => {
                    self.buf.push_back(line);
                    self.buf_tail += 1;
                }
                None => return,
            }
        }
    }

    // Move the cursor the minimal distance forward such that the last line is
    // visible.
    // TODO: This should also work in the other direction.
    pub fn show_last_line(&mut self) {
        let desired_pos = self.buf_tail.saturating_sub(self.area.h as usize);
        if self.pos < desired_pos {
            self.pos = desired_pos;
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
            if i + self.area.top() > self.area.bot() {
                return;
            }
            let highlight = match highlighted_line {
                Some(nr) => self.pos + i as usize == nr,
                None => false,
            };
            self.print_line(self.area.top() + i, line, highlight);
            i += 1;
        }
    }

    // TODO: For now we always truncate, but we probably want to allow wrapping
    // behavior, too if desired.
    fn print_line(&self, x: u16, line: &Line, highlight: bool) {
        let split = split_at_visible(&line.data, self.area.w.into(), self.area.left().into());
        // TODO: This can result in wrong output if the line ends with a tab.
        let adjusted_width =
            ((self.area.w as usize) + split.line.len()).saturating_sub(split.vis_len);
        print!(
            "{}{}{: <w$}{}", //
            mc!(x, self.area.left()),
            if line.highlight || highlight {
                "\x1b[44m"
            } else {
                ""
            },
            split.line,
            if line.highlight || highlight {
                "\x1b[0m"
            } else {
                ""
            },
            w = adjusted_width,
        );
    }
}
