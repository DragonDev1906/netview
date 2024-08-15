use std::net::Ipv6Addr;

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u32, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::CDisplay,
};

use super::IpProtocol;

pub struct IPv6<'a> {
    pub version_class_flowlabel: u32,
    pub next_header: IpProtocol,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,

    // Doesn't include next_header or length
    pub hop_by_hop_extension: Option<&'a [u8]>,
    pub routing_extension: Option<RoutingExtension<'a>>,
    pub fragment_extension: Option<FragmentExtension>,
    pub destination_options: Option<&'a [u8]>,
}

impl CDisplay<&Config> for IPv6<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if c.vis.ip >= DetailLevel::Minimal {
            write!(
                f,
                "{}{}->{}{}",
                self.src,
                c.color.syntax(),
                c.color.reset(),
                self.dst,
            )?;
        }
        if c.vis.ip >= DetailLevel::Complete {
            write!(
                f,
                " {}hops={}, class={}, label={}{}",
                c.color.common_options(),
                self.hop_limit,
                self.version_class_flowlabel >> 20 & 0xff,
                self.version_class_flowlabel & 0x0fffff,
                c.color.reset(),
            )?;
        }
        if c.vis.ip >= DetailLevel::Details {
            if let Some(ext) = self.hop_by_hop_extension {
                write!(f, " hop_by_hop={}", ext.encode_hex::<String>())?;
            }
            if let Some(ext) = &self.routing_extension {
                write!(
                    f,
                    " routing=({}, {}, {})",
                    ext.routing_type,
                    ext.segments_left,
                    ext.data.encode_hex::<String>()
                )?;
            }
            if let Some(ext) = &self.fragment_extension {
                write!(
                    f,
                    " fragment=({}, {}, {})",
                    ext.offset,
                    if ext.more_fragments { "MF" } else { "" },
                    ext.id
                )?;
            }
            if let Some(ext) = &self.destination_options {
                write!(f, " destination_options={}", ext.encode_hex::<String>())?;
            }
        }
        Ok(())
    }
}

pub struct RoutingExtension<'a> {
    pub routing_type: u8,
    pub segments_left: u8,
    pub data: &'a [u8],
}

pub struct FragmentExtension {
    pub offset: u16,
    pub more_fragments: bool,
    pub id: u32,
}

fn ipv6addr(i: &[u8]) -> IResult<&[u8], Ipv6Addr> {
    let (o, addr) = take(16usize)(i)?;
    let addr: [u8; 16] = addr.try_into().unwrap();
    Ok((o, addr.into()))
}

// See https://www.rfc-editor.org/rfc/rfc2460
pub fn ipv6(i: &[u8]) -> IResult<&[u8], IPv6<'_>> {
    // IPv6 header
    let (i, (version_class_flowlabel, _payload_length)) = (be_u32, be_u16).parse(i)?;
    let (i, (mut next_header, hop_limit)) = (be_u8, be_u8).parse(i)?;
    let (mut i, (src, dst)) = (ipv6addr, ipv6addr).parse(i)?;

    // Process extensions
    // Note: Ordering is strongly recommended for the sender, but strictly
    // speaking having them out-of-order is allowed (except for the hop-by-hop extension).
    // See https://www.rfc-editor.org/rfc/rfc2460#section-4.1
    // TODO: Could be interesting to highlight nodes that don't do this.
    let mut hop_by_hop_extension = None;
    let mut routing_extension = None;
    let mut fragment_extension = None;
    let mut destination_options = None;
    loop {
        match next_header {
            0 => {
                // Hop-by-Hop
                let (o, (nh, len)) = (be_u8, be_u8).parse(i)?;
                // Length of options including padding
                let options_len = len as usize * 8 + 6;
                let (o, options) = take(options_len)(o)?;

                hop_by_hop_extension = Some(options);
                i = o;
                next_header = nh;
            }
            43 => {
                // Routing
                let (o, (nh, len, routing_type, segments_left)) =
                    (be_u8, be_u8, be_u8, be_u8).parse(i)?;
                let (o, _reserved) = be_u32(o)?;
                // Length of options including padding
                let options_len = len as usize * 8;
                let (o, data) = take(options_len)(o)?;

                routing_extension = Some(RoutingExtension {
                    routing_type,
                    segments_left,
                    data,
                });
                i = o;
                next_header = nh;
            }
            44 => {
                // Fragment
                let (o, (nh, _reserved, offset_flags)) = (be_u8, be_u8, be_u16).parse(i)?;
                let offset = offset_flags >> 3;
                let _reserved = (offset_flags >> 1) & 0x03;
                let more_fragments = offset_flags & 0x01 > 0;
                let (o, id) = be_u32(o)?;

                fragment_extension = Some(FragmentExtension {
                    offset,
                    more_fragments,
                    id,
                });
                i = o;
                next_header = nh;
            }
            60 => {
                // Destination Options
                let (o, (nh, len)) = (be_u8, be_u8).parse(i)?;
                // Length of options including padding
                let options_len = len as usize * 8 + 6;
                let (o, options) = take(options_len)(o)?;

                destination_options = Some(options);
                i = o;
                next_header = nh;
            }
            _ => break,
        }
    }

    Ok((
        i,
        IPv6 {
            version_class_flowlabel,
            next_header: IpProtocol(next_header),
            hop_limit,
            src,
            dst,
            hop_by_hop_extension,
            routing_extension,
            fragment_extension,
            destination_options,
        },
    ))
}
