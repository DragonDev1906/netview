use std::{
    collections::{hash_map::Entry, HashMap},
    fmt::Display,
    net::Ipv4Addr,
};

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::CDisplay,
};

use super::IpProtocol;

#[derive(Debug, Copy, Clone)]
pub struct IPv4<'a> {
    pub src_addr: Ipv4Addr,
    pub dst_addr: Ipv4Addr,
    pub protocol: IpProtocol,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    pub fragment_offset: u16,
    pub options: &'a [u8],
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct IPv4ReconstructKey {
    pub src_addr: Ipv4Addr,
    pub dst_addr: Ipv4Addr,
    pub protocol: IpProtocol,
}

impl From<&IPv4<'_>> for IPv4ReconstructKey {
    fn from(v: &IPv4<'_>) -> Self {
        Self {
            src_addr: v.src_addr,
            dst_addr: v.dst_addr,
            protocol: v.protocol,
        }
    }
}

impl IPv4<'_> {
    pub(crate) fn fmt_details(
        &self,
        c: &Config,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        if self.dont_fragment | self.more_fragments {
            write!(f, " {}", c.color.flags())?;
        }
        if self.dont_fragment {
            write!(f, "D")?;
        }
        if self.more_fragments {
            write!(f, "F")?;
        }
        if self.fragment_offset > 0 {
            write!(
                f,
                " {}offset={}",
                c.color.common_options(),
                self.fragment_offset
            )?;
        }
        c.color.reset().fmt(f)?;
        // TODO: Might want to change this to be printed as unusual
        if c.vis.ip >= DetailLevel::Complete {
            if self.options.len() > 0 {
                write!(
                    f,
                    " options={}{}{}",
                    c.color.hex(),
                    self.options.encode_hex::<String>(),
                    c.color.reset()
                )?;
            }
        }
        Ok(())
    }
}

impl CDisplay<&Config> for IPv4<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}->{}", self.src_addr, self.dst_addr)?;
        self.fmt_details(c, f)
    }
}

fn addr(i: &[u8]) -> IResult<&[u8], [u8; 4]> {
    let (i, value) = take(4usize)(i)?;
    Ok((i, value.try_into().unwrap()))
}

pub fn ipv4(i: &[u8]) -> IResult<&[u8], IPv4<'_>> {
    let (i, (version_and_ihl, _dscp_ecn, _total_length)) = (be_u8, be_u8, be_u16).parse(i)?;
    let (i, (_identification, flags_fragmentoffset)) = (be_u16, be_u16).parse(i)?;
    let (i, (_ttl, protocol, _header_checksum)) = (be_u8, be_u8, be_u16).parse(i)?;
    let (i, (src_addr, dst_addr)) = (addr, addr).parse(i)?;

    let version = (version_and_ihl & 0xf0) >> 4;
    let header_length = 4 * (version_and_ihl & 0x0f);
    let _reserved = flags_fragmentoffset & 0x8000;
    let dont_fragment = flags_fragmentoffset & 0x4000 != 0;
    let more_fragments = flags_fragmentoffset & 0x2000 != 0;
    let fragment_offset = flags_fragmentoffset & 0x1fff;

    assert!(header_length >= 5 * 4);
    assert_eq!(version, 4, "Always 4 for IPv4");

    let (i, options) = take(header_length - 5 * 4)(i)?;

    Ok((
        i,
        IPv4 {
            src_addr: src_addr.into(),
            dst_addr: dst_addr.into(),
            protocol: IpProtocol(protocol),
            dont_fragment,
            more_fragments,
            fragment_offset,
            options,
        },
    ))
}

#[derive(Debug, Default)]
pub struct IPv4Reconstructor {
    partial_packets: HashMap<IPv4ReconstructKey, Vec<u8>>,
}

impl IPv4Reconstructor {
    pub fn reconstruct<'a>(
        &mut self,
        ip: &IPv4<'_>,
        payload: &'a [u8],
    ) -> ReconstructedPayload<'a> {
        // TODO: Could be interesting to look for packets that are fragemnted
        // and have the DoNotFragment flag.

        // Fast path, as most packets are not fragmented
        if ip.fragment_offset == 0 && !ip.more_fragments {
            return ReconstructedPayload::NotFragmented(payload);
        }
        let entry = self.partial_packets.entry(ip.into());
        match (ip.fragment_offset == 0, ip.more_fragments, entry) {
            (true, true, Entry::Occupied(_)) => todo!(), // Invalid package
            (true, true, Entry::Vacant(e)) => {
                e.insert(payload.to_vec());
                ReconstructedPayload::Incomplete
            }
            (true, false, _) => unreachable!(), // Handled by fast path
            (false, true, Entry::Occupied(mut e)) => {
                e.get_mut().extend_from_slice(payload);
                ReconstructedPayload::Incomplete
            }
            (false, _, Entry::Vacant(_)) => ReconstructedPayload::MissingStart,
            (false, false, Entry::Occupied(e)) => {
                let mut data = e.remove();
                data.extend_from_slice(payload);
                ReconstructedPayload::Finished(data)
            }
        }
    }
}

pub enum ReconstructedPayload<'a> {
    NotFragmented(&'a [u8]),
    Finished(Vec<u8>),
    Incomplete,
    MissingStart,
}
