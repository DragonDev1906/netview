use nom::{
    bytes::complete::{tag, take},
    combinator::opt,
    number::complete::be_u16,
    sequence::{preceded, Tuple},
    IResult,
};

use crate::MacAddr;

use super::Ethertype;

#[derive(Debug)]
pub struct Ethernet {
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub vlan_tag: Option<u16>,
    pub ethertype: Ethertype,
}

impl Ethernet {
    pub(crate) fn fmt_details(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(vlan_tag) = self.vlan_tag {
            let priority = (vlan_tag >> 13) & 0x7;
            let drop_eligible = (vlan_tag >> 12) & 0x1;
            let vlan_id = vlan_tag & 0x0fff;
            let priority_str = match priority {
                0 => "BE", // Best effort
                1 => "BK", // Background
                2 => "EE", // Excelent Effort
                3 => "CA", // Critical Applications
                4 => "VI", // Video <100 ms latency + jitter
                5 => "VO", // Voice <10 ms latency + jitter
                6 => "IC", // Internetwork Control
                7 => "NC", // Network control
                _ => unreachable!(),
            };
            let dei_str = if drop_eligible == 0 { "" } else { "DEI" };

            write!(f, " {priority_str} {dei_str}")?;

            if vlan_id > 0 {
                write!(f, " #{vlan_id}")?;
            }
        }
        Ok(())
    }
}

// TODO: Remove?
impl core::fmt::Display for Ethernet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}->{}", self.src_mac, self.dst_mac)?;

        self.fmt_details(f)
    }
}

fn mac(i: &[u8]) -> IResult<&[u8], [u8; 6]> {
    let (i, value) = take(6usize)(i)?;
    Ok((i, value.try_into().unwrap()))
}

/// Note: This returns the entire tag (TCI), not just the vlan-ID.
/// I contains the payloat
// See https://en.wikipedia.org/wiki/IEEE_802.1Q for details of the format
// See https://en.wikipedia.org/wiki/IEEE_P802.1p for the priority levels
fn vlan_tag(i: &[u8]) -> IResult<&[u8], u16> {
    preceded(tag([0x81, 0x00]), be_u16)(i)
}

pub fn ethernet(i: &[u8]) -> IResult<&[u8], Ethernet> {
    let (i, (dst_mac, src_mac, vlan_tag, ethertype_or_length)) =
        (mac, mac, opt(vlan_tag), be_u16).parse(i)?;

    let (i, ethertype) = match ethertype_or_length {
        // Strip padding bytes (minimum packet length in Ethernet)
        len @ 0..=1535 => (&i[0..len as usize], Ethertype::LLC),
        // Contains the packet instead of a lenth
        v @ 1536.. => (i, Ethertype::EtherType(v)),
    };
    let payload = i;

    Ok((
        payload,
        Ethernet {
            dst_mac: MacAddr(dst_mac),
            src_mac: MacAddr(src_mac),
            vlan_tag,
            ethertype,
        },
    ))
}
