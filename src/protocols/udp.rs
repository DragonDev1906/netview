use std::fmt::{Display, Formatter};

use nom::{number::complete::be_u16, sequence::Tuple, IResult};

#[derive(Debug)]
pub struct UDP {
    pub src_port: u16,
    pub dst_port: u16,
}

impl Display for UDP {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\x1b[90m->\x1b[0m{}", self.src_port, self.dst_port)
    }
}

pub fn udp(i: &[u8]) -> IResult<&[u8], UDP> {
    let (i, (src_port, dst_port)) = (be_u16, be_u16).parse(i)?;
    let (i, (length, _checksum)) = (be_u16, be_u16).parse(i)?;

    let payload = &i[..(length - 8).into()];

    Ok((payload, UDP { src_port, dst_port }))
}
