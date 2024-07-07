use std::net::Ipv4Addr;

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::fmt_mac;

#[derive(Debug)]
pub struct Arp<'a> {
    pub hw_addr_type: u16,
    pub proto_addr_type: u16,
    pub opcode: Opcode,
    pub src_hw_addr: &'a [u8],
    pub src_proto_addr: &'a [u8],
    pub dst_hw_addr: &'a [u8],
    pub dst_proto_addr: &'a [u8],
}

impl<'a> core::fmt::Display for Arp<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Who has {dst_p} answer {src_p} at {src_hw}
        // {src_p} is at {src_hw}

        match self.opcode {
            Opcode::Request => {
                write!(f, "Who has ")?;
                match <[u8; 4]>::try_from(self.dst_proto_addr) {
                    Ok(ip) => Ipv4Addr::fmt(&ip.into(), f),
                    Err(_) => write!(f, "{}", self.dst_proto_addr.encode_hex::<String>()),
                }?;
                write!(f, " answer ")?;
                match <[u8; 4]>::try_from(self.src_proto_addr) {
                    Ok(ip) => Ipv4Addr::fmt(&ip.into(), f),
                    Err(_) => write!(f, "{}", self.src_proto_addr.encode_hex::<String>()),
                }?;
                write!(f, " at ")?;
                match <[u8; 6]>::try_from(self.src_hw_addr) {
                    Ok(v) => fmt_mac(f, v),
                    Err(_) => write!(f, "{}", self.src_hw_addr.encode_hex::<String>()),
                }
            }
            Opcode::Response => {
                match <[u8; 4]>::try_from(self.src_proto_addr) {
                    Ok(ip) => Ipv4Addr::fmt(&ip.into(), f),
                    Err(_) => write!(f, "{}", self.src_proto_addr.encode_hex::<String>()),
                }?;
                write!(f, " is at ")?;
                match <[u8; 6]>::try_from(self.src_hw_addr) {
                    Ok(v) => fmt_mac(f, v),
                    Err(_) => write!(f, "{}", self.src_hw_addr.encode_hex::<String>()),
                }?;
                write!(f, " (tell ")?;
                match <[u8; 4]>::try_from(self.dst_proto_addr) {
                    Ok(ip) => Ipv4Addr::fmt(&ip.into(), f),
                    Err(_) => write!(f, "{}", self.dst_proto_addr.encode_hex::<String>()),
                }?;
                write!(f, " at ")?;
                match <[u8; 6]>::try_from(self.dst_hw_addr) {
                    Ok(v) => fmt_mac(f, v),
                    Err(_) => write!(f, "{}", self.dst_hw_addr.encode_hex::<String>()),
                }?;
                write!(f, ")")
            }
        }
    }
}

#[derive(Debug)]
pub enum Opcode {
    Request,
    Response,
}

pub fn arp(i: &[u8]) -> IResult<&[u8], Arp> {
    let (i, (hw_addr_type, proto_addr_type, hw_addr_len, proto_addr_len, opcode)) =
        (be_u16, be_u16, be_u8, be_u8, be_u16).parse(i)?;
    let (i, (src_hw_addr, src_proto_addr)) = (take(hw_addr_len), take(proto_addr_len)).parse(i)?;
    let (i, (dst_hw_addr, dst_proto_addr)) = (take(hw_addr_len), take(proto_addr_len)).parse(i)?;

    // Incomplete, see https://datatracker.ietf.org/doc/html/rfc1700#page-163
    let opcode = match opcode {
        1 => Opcode::Request,
        2 => Opcode::Response,
        _ => todo!(), // Error
    };

    Ok((
        i,
        Arp {
            hw_addr_type,
            proto_addr_type,
            opcode,
            src_hw_addr,
            src_proto_addr,
            dst_hw_addr,
            dst_proto_addr,
        },
    ))
}
