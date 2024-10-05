// TODO: Should probably be renamed
mod r#box;
mod container;

pub use container::{Container, Line};
pub use r#box::Box;

use crate::libc::ioctl::TerminalSize;

#[derive(Debug, Copy, Clone)]
pub struct Area {
    // 1:1 = Top-Left
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

// TODO: Better handling of overflows, we can probably remove a bunch of panic
// paths by having a x+w <= u16 invariant.
impl Area {
    // First row
    pub fn top(&self) -> u16 {
        self.x
    }
    // Last row
    pub fn bot(&self) -> u16 {
        self.x + self.h - 1
    }
    // First col
    pub fn left(&self) -> u16 {
        self.y
    }
    // Last col
    pub fn right(&self) -> u16 {
        self.y + self.w - 1
    }

    pub fn empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }
}

impl From<TerminalSize> for Area {
    fn from(ts: TerminalSize) -> Self {
        Self {
            x: 1,
            y: 1,
            w: ts.cols,
            h: ts.rows,
        }
    }
}

// Move cursor format string
#[macro_export]
macro_rules! mc {
    ($x:expr, $y:expr) => {
        format_args!("\x1b[{};{}H", $x, $y)
    };
}

pub fn clear() {
    print!("\x1b[2J");
}

/// Truncate a byte after `max_len` visible (non-escape-sequence) characters
/// (does not take graphemes into consideration, and assumes all runes are one
/// character, which is also wrong). However this works as long as every
/// character fits into one rune.
///
/// Examples that break this:
/// - Emojis
/// - runes adding smething to the previous one
pub fn truncate_visible(s: &str, max_len: usize, start_col: usize) -> &str {
    split_at_visible(s, max_len, start_col).line
}

const TAB_SIZE: usize = 8;

pub struct Split<'a> {
    line: &'a str,
    vis_len: usize,
    remainder: Option<&'a str>,
}

pub fn split_at_visible(s: &str, max_len: usize, start_col: usize) -> Split<'_> {
    // Unfortunately this only works for the escape codes specified here. This
    // also doesn't work well for graphemes longer than one rune. But we don't
    // use those.
    let mut count = 0;
    let mut in_escape_seq = false;
    let mut iter = s.char_indices().into_iter();
    // Cannot use a for loop because that would mean we can't manually use next()
    // in the body.
    while let Some((_, c)) = iter.next() {
        if in_escape_seq {
            match c {
                '[' => {}
                '0'..='9' | ';' => {}
                _ => in_escape_seq = false,
            }
        } else {
            match c {
                '\x1b' => in_escape_seq = true,
                '\t' => {
                    count = (start_col + count).next_multiple_of(TAB_SIZE) - 1;
                }
                _ => count += 1,
            }
        }
        if count >= max_len {
            // Include this character in the return value
            match iter.next() {
                // Due to iterating over chars we're always at a valid char
                // boundry.
                Some((i, _)) => {
                    return Split {
                        line: &s[..i],
                        vis_len: count,
                        remainder: Some(&s[i..]),
                    }
                }
                // Nothing left, return the entire string
                None => break,
            }
        }
    }
    Split {
        line: s,
        vis_len: count,
        remainder: None,
    }
}
