use std::fmt::Display;

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u32, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::{CDisplay, CWith},
};

#[derive(Debug, Clone)]
pub struct TCP<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    // pub options: &'a [u8],
    pub options: Vec<TcpOption<'a>>,
}

/// Does not include NOP and kind=0
// See https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-1
#[derive(Debug, Copy, Clone)]
pub enum TcpOption<'a> {
    Timestamps {
        timestamp_sent: u32,
        timestamp_last_received: u32,
    },
    Unknown {
        kind: u8,
        data: &'a [u8],
    },
}

impl CDisplay<&Config> for TcpOption<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpOption::Timestamps {
                timestamp_sent,
                timestamp_last_received,
            } => write!(
                f,
                "{}Timestamps({timestamp_sent}, {timestamp_last_received}){}",
                c.color.common_options(),
                c.color.reset()
            ),
            TcpOption::Unknown { kind, data } => {
                write!(
                    f,
                    "{kind}({}{}{})",
                    c.color.hex(),
                    data.encode_hex::<String>(),
                    c.color.reset()
                )
            }
        }
    }
}

impl TCP<'_> {
    pub fn is_syn(&self) -> bool {
        self.flags & 0x02 > 0
    }
    pub fn is_ack(&self) -> bool {
        self.flags & 0x10 > 0
    }
}

impl TCP<'_> {
    pub fn fmt_ports(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}{}->{}{} ",
            self.src_port,
            c.color.syntax(),
            c.color.reset(),
            self.dst_port
        )
    }

    pub fn fmt_details(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        c.color.flags().fmt(f)?;
        if self.flags & 0x80 > 0 {
            write!(f, "C")?;
        }
        if self.flags & 0x40 > 0 {
            write!(f, "E")?;
        }
        if self.flags & 0x20 > 0 {
            write!(f, "U")?;
        }
        if self.flags & 0x08 > 0 {
            write!(f, "P")?;
        }
        if self.flags & 0x04 > 0 {
            write!(f, "R")?;
        }
        if self.is_syn() {
            write!(f, "S")?;
        }
        if self.flags & 0x01 > 0 {
            write!(f, "F")?;
        }
        if self.is_ack() {
            write!(f, ".")?;
        }
        c.color.reset().fmt(f)?;
        if c.vis.transport_layer >= DetailLevel::Complete {
            for opt in &self.options {
                write!(f, " {}", opt.with(c))?;
            }
        }
        Ok(())
    }
}

impl CDisplay<&Config> for TCP<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_ports(c, f)?;
        self.fmt_details(c, f)
    }
}

fn option(i: &[u8]) -> IResult<&[u8], Option<TcpOption<'_>>> {
    let (i, kind) = be_u8(i)?;
    match kind {
        0 => return Ok((&[], None)), // End of operations
        1 => return Ok((i, None)),   // NOP
        _ => {}
    };
    let (i, len) = be_u8(i)?;
    let (i, opt_data) = take(len - 2)(i)?;

    let opt = match kind {
        0 | 1 => unreachable!(),
        8 => {
            // See https://www.rfc-editor.org/rfc/rfc7323.html#section-3
            let (_, (timestamp_sent, timestamp_last_received)) =
                (be_u32, be_u32).parse(opt_data)?;
            TcpOption::Timestamps {
                timestamp_sent,
                timestamp_last_received,
            }
        }
        _ => {
            // Unknown option, according to the specs we ought to ignore it
            // without error.
            TcpOption::Unknown {
                kind,
                data: opt_data,
            }
        }
    };

    Ok((i, Some(opt)))
}

/// tcp options do not have a length associated with them (separate field), so
/// this always consumes the entire input.
// There probably is a combinator to do this, but I couldn't find it
fn options(mut i: &[u8]) -> IResult<&[u8], Vec<TcpOption<'_>>> {
    let mut opts = vec![];

    while !i.is_empty() {
        let (o, opt) = option(i)?;
        i = o;
        if let Some(opt) = opt {
            opts.push(opt);
        }
    }
    Ok((&[], opts))
}

pub fn tcp(i: &[u8]) -> IResult<&[u8], TCP<'_>> {
    let (i, (src_port, dst_port)) = (be_u16, be_u16).parse(i)?;
    let (i, (_seq_num, _ack_num)) = (be_u32, be_u32).parse(i)?;
    let (i, (data_offset_and_res, flags, _window)) = (be_u8, be_u8, be_u16).parse(i)?;
    let (i, (_checksum, _urgent)) = (be_u16, be_u16).parse(i)?;
    // TODO: options
    // TODO: data

    let data_offset = (data_offset_and_res & 0xf0) >> 2; // Bits contain number of 32-byte blocks

    let (i, opts) = take(data_offset - 5 * 4)(i)?;
    let (_, options) = options(opts)?;

    Ok((
        i,
        TCP {
            src_port,
            dst_port,
            flags,
            options,
        },
    ))
}
