use std::fs::File;
use std::os::fd::IntoRawFd;

use super::c::{ioctl, Winsize, TIOCGWINSZ};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TerminalSize {
    pub rows: u16,
    pub cols: u16,
}

pub fn get_terminal_size() -> std::io::Result<TerminalSize> {
    // TODO: This doesn't work in all situations, but is sufficient for now.
    let file = File::open("/dev/tty")?;
    let fd = file.into_raw_fd();
    let mut winsize = Winsize::default();
    let errcode = unsafe { ioctl(fd, TIOCGWINSZ.into(), &mut winsize) };
    if errcode != 0 {
        todo!("Could not get termianl size")
    }
    Ok(TerminalSize {
        rows: winsize.ws_row,
        cols: winsize.ws_col,
    })
}
