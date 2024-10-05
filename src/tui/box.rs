use crate::{mc, tui::truncate_visible};

use super::Area;

#[derive(Debug, Copy, Clone)]
pub struct Box<'a> {
    pub area: Area,
    pub border_color: &'a str,
}

impl Box<'_> {
    pub fn draw_top_line(&self, title: Option<&str>) {
        if self.area.empty() {
            return; // Nothing to do
        }
        print!(
            "{}{}{:─<w$}{}",
            mc!(self.area.top(), self.area.left()),
            self.border_color,
            "┌",
            "┐",
            w = (self.area.w - 1).into(), // Includes left corner
        );
        // We have some overdraw here, but it should be fine
        let max_title_len = self.area.w.saturating_sub(4);
        if max_title_len > 0 {
            if let Some(title) = title {
                // Default to white for drawing the title (as the caller likely
                // assumes this to be the case).
                print!(
                    "{}┐\x1b[0m{}{}┌",
                    mc!(self.area.top(), self.area.left() + 1),
                    truncate_visible(title, max_title_len.into(), self.area.left().into()),
                    self.border_color
                )
            }
        }
        // Be nice to whoever comes after us
        print!("\x1b[0m")
    }
    pub fn draw_bottom_line(&self) {
        if self.area.empty() {
            return; // Nothing to do
        }
        print!(
            "{}{}{:─<w$}{}\x1b[0m",
            mc!(self.area.bot(), self.area.left()),
            self.border_color,
            "└",
            "┘",
            w = (self.area.w - 1).into(), // Includes left corner
        );
    }
    pub fn draw_vertical_lines(&self, fill: bool) {
        if self.area.empty() {
            return; // Nothing to do
        }
        for i in 1..=self.area.h.saturating_sub(2) {
            let x = self.area.top() + i;
            if fill {
                print!(
                    "{}{}{: <w$}{}",
                    mc!(x, self.area.left()),
                    self.border_color,
                    "│",
                    "│",
                    w = (self.area.w - 1).into(), // Includes left vertical line++
                );
            } else {
                print!(
                    "{}{}{}{}{}",
                    mc!(x, self.area.left()),
                    self.border_color,
                    "│",
                    mc!(x, self.area.right()),
                    "│"
                );
            }
        }
        // Be nice to whoever comes after us
        print!("\x1b[0m")
    }

    pub fn draw(&self, title: Option<&str>, fill: bool) {
        let area = self.area;
        if area.empty() {
            return; // Nothing to do
        }
        self.draw_top_line(title);
        self.draw_bottom_line();
        self.draw_vertical_lines(fill);
    }

    pub fn inner(&self) -> Area {
        Area {
            x: self.area.x + 1,
            y: self.area.y + 1,
            w: self.area.w.saturating_sub(2),
            h: self.area.h.saturating_sub(2),
        }
    }
}

// Hard to test the look, this only tests for panics
#[cfg(test)]
mod test {
    use std::ops::RangeInclusive;

    use crate::tui::Area;

    use super::Box;

    /// Returns an iterator with all possible combinations of x,y,w,h in that range.
    fn sizes(range: RangeInclusive<u16>) -> impl Iterator<Item = Area> {
        let a = range.clone().zip(range);
        a.clone().zip(a).map(|((x, y), (w, h))| Area { x, y, w, h })
    }

    #[test]
    fn small_size() {
        for area in sizes(0..=4) {
            let b = Box {
                area,
                border_color: "",
            };
            // Test all public functions (to ensure we didn't miss a check
            // somewhere).
            b.draw_top_line(None);
            b.draw_top_line(Some(""));
            b.draw_top_line(Some("Hello"));
            b.draw_bottom_line();
            b.draw_vertical_lines(false);
            b.draw_vertical_lines(true);
            b.draw(None, false);
            b.inner();
        }
    }
}
