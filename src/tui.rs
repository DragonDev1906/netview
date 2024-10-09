// TODO: Should probably be renamed
mod r#box;
mod chunked_line;
mod container;
mod line_buffer;

pub use chunked_line::Line;
pub use container::Container;
pub use line_buffer::LineBuffer;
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

pub fn clear_keep_scrollback() {
    // On first application start we want to keep the preious commands in the
    // scrollback buffer. There has to be a way to reset the terminal to the
    // state it was in before we started executing (less does so), but as of now
    // I don't know how. I'm also not sure if we actually want that. At the
    // moment (at least while developing) it is nice to see the previous output
    // after exiting.
    print!("\x1b[2J")
}

pub fn clear_no_scrollback() {
    // `\x1b[2m` results in our output spamming the scrollback buffer, this
    // doesn't.
    print!("\x1b[H\x1b[J");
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

pub struct RawSplit {
    len: usize,
    vis_len: usize,
}

/// The returned data is only valid as long as the string is not modified. This
/// allows storing the offsets/lengths in the same struct as the owned string,
/// which wouldn't be possible with `&str` because Rust doesn't support
/// self-referential structs (except when they are pinned).
pub fn split_at_visible_raw(s: &str, max_len: usize, start_col: usize) -> RawSplit {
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
                    return RawSplit {
                        len: i,
                        vis_len: count,
                    }
                }
                // Nothing left, return the entire string
                None => break,
            }
        }
    }
    RawSplit {
        len: s.len(),
        vis_len: count,
    }
}

pub fn split_at_visible(s: &str, max_len: usize, start_col: usize) -> Split<'_> {
    let split = split_at_visible_raw(s, max_len, start_col);
    if split.len == s.len() {
        Split {
            line: s,
            vis_len: split.vis_len,
            remainder: None,
        }
    } else {
        Split {
            line: &s[..split.len],
            vis_len: split.vis_len,
            remainder: Some(&s[split.len..]),
        }
    }
}

/// Read style information from a string with ansi color codes and return a
/// short way to represent the same style. This string doesn't contain visible
/// characters outside of the ansi escape code.
///
/// At the moment this does not return the shortest possible escape code and may
/// contain style changes that do not have an effect on the final output.
///
/// This probably doesn't support all escape codes that impact the style.
///
/// # Returns
/// Returns None if the string ends with an unfinished escape sequence
pub fn filter_style_escape_sequences(mut s: &str) -> Option<String> {
    let mut out = "".to_string();
    while let Some(pos) = s.find("\x1b[") {
        // > finally by a single "final byte" in the range 0x40–0x7E (ASCII @A–Z[\]^_`a–z{|}~)
        //
        // Length of the escape sequence
        let len = (&s[pos + 2..]).find(|c| (c as u32) >= 0x40 && (c as u32) < 0x80)?;
        let (escape_seq, remainder) = (&s[pos..]).split_at(len + 3);
        // Do some basic matching to shorten the sequence a bit. This
        // doesn't mean we generate the shortest sequence, but we are often
        // resetting the styles in the escape sequences we use. While
        // testing the output sequence was always the most compact one
        // possible. This may change in the future of course.
        match escape_seq {
            // Ignore non-style related escape sequences (shouldn't be in our data)
            seq if !seq.ends_with('m') => {}
            // Ignore all previous sequences if we encounter a "reset style".
            "\x1b[m" | "\x1b[0m" => out.truncate(0),
            // Do the same if the new one starts with a reset, then insert the
            // rest of the escape sequence.
            seq if seq.starts_with("\x1b[0;") => {
                out.truncate(0);
                out += "\x1b[";
                out += &seq[4..];
            }
            // Output all other style escape codes.
            seq => out += seq,
        }
        s = remainder
    }
    Some(out)
}
