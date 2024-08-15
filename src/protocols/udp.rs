use std::fmt::Formatter;

use nom::{number::complete::be_u16, sequence::Tuple, IResult};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::CDisplay,
};

#[derive(Debug)]
pub struct UDP {
    pub src_port: u16,
    pub dst_port: u16,
}

impl CDisplay<&Config> for UDP {
    fn cfmt(&self, c: &Config, f: &mut Formatter<'_>) -> std::fmt::Result {
        if c.vis.transport_layer >= DetailLevel::Minimal {
            write!(
                f,
                "{}{}->{}{}",
                self.src_port,
                c.color.syntax(),
                c.color.reset(),
                self.dst_port
            )?;
        }
        Ok(())
    }
}

pub fn udp(i: &[u8]) -> IResult<&[u8], UDP> {
    let (i, (src_port, dst_port)) = (be_u16, be_u16).parse(i)?;
    let (i, (length, _checksum)) = (be_u16, be_u16).parse(i)?;

    let payload = &i[..(length - 8).into()];

    Ok((payload, UDP { src_port, dst_port }))
}
