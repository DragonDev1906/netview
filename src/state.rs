use std::{collections::HashMap, fmt::Display, net::Ipv4Addr};

use crate::{
    protocols::{
        arp::{self, Arp},
        ethernet::Ethernet,
    },
    MacAddr,
};

#[derive(Debug, Hash, Eq, PartialEq)]
pub enum Identity {
    Ipv4 { mac: MacAddr, ip: Ipv4Addr },
    // Ipv6 { mac: MacAddr, ip: Ipv6Addr },
    Ipv4Only(Ipv4Addr),
    // Ipv6Only(Ipv6Addr),
    // MacOnly(MacAddr),
}

// #[derive(Debug)]
// struct LinkData {
//     protocols: Vec<Protocol>,
// }

// #[derive(Debug)]
// enum Protocol {
//     // Asked for this node via DNS
//     Dns,
//     // Asked for this node via ARP
//     Arp,
//     Udp { port: u16 },
//     Tcp { port: u16 },
// }

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct LinkTypes(u16);

impl std::fmt::Debug for LinkTypes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_set();
        if self.0 & Self::SENT_ARP_REQUEST.0 > 0 {
            list.entry(&"ARP");
        }
        if self.0 & Self::SENT_PACKAGE.0 > 0 {
            list.entry(&"PKT");
        }
        list.finish()
    }
}

impl LinkTypes {
    pub const SENT_ARP_REQUEST: LinkTypes = LinkTypes(0x0001);
    pub const SENT_PACKAGE: LinkTypes = LinkTypes(0x0002);
}

impl std::ops::BitOr for LinkTypes {
    type Output = LinkTypes;

    fn bitor(self, rhs: Self) -> Self::Output {
        LinkTypes(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for LinkTypes {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0
    }
}

/// The data stored for every (MAC+IP) pair
#[derive(Debug, Default)]
pub struct NodeData {
    // TODO: We probably want to store what kind of link it is here:
    // - Communicated with
    // - Asked for
    pub links: HashMap<Identity, LinkTypes>,
    pub arp_self_request: bool,
    // dns_requests: HashSet<String>,
}

#[derive(Debug, Default)]
pub struct State {
    // All nodes (MAC+IP) we have seen communicate on the network.
    pub nodes: HashMap<Identity, NodeData>,
}

// We likely won't use this in the long term, but it is (often) easier to read
// than Debug.
impl Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (identity, node) in &self.nodes {
            writeln!(f, "{identity:?}")?;
            writeln!(f, "    arp_self_request={}", node.arp_self_request)?;
            for (link, ty) in &node.links {
                writeln!(f, "    {link:?}: {ty:?}")?;
            }
        }
        Ok(())
    }
}

impl State {
    pub fn add_links(&mut self, src: Identity, dst: Identity, links: LinkTypes) {
        self.nodes
            .entry(src)
            .or_default()
            .links
            .entry(dst)
            .and_modify(|t| *t |= links)
            .or_insert(links);
    }

    pub fn apply_arp(&mut self, eth: Ethernet, arp: Arp<'_>) {
        match arp.opcode {
            arp::Opcode::Request => {
                if eth.src_mac != arp.src_hw_addr {
                    println!("UNUSUAL: Arp src MAC != eth MAC");
                }
                // ARP isn't used with IPv6 (note that this can break in unusual networks)
                let src_ip: [u8; 4] = arp.src_proto_addr.try_into().unwrap();
                let dst_ip: [u8; 4] = arp.dst_proto_addr.try_into().unwrap();
                let src = Identity::Ipv4 {
                    mac: eth.src_mac.into(),
                    ip: src_ip.into(),
                };
                // If this is only a check if someone else has the own
                // IP we just write that down (could be useful for
                // host/OS identification) instead of adding it to the map.
                if src_ip == dst_ip {
                    self.nodes
                        .entry(src)
                        .and_modify(|n| n.arp_self_request = true)
                        .or_insert(NodeData {
                            links: Default::default(),
                            arp_self_request: true,
                        });
                } else {
                    self.add_links(
                        src,
                        Identity::Ipv4Only(dst_ip.into()),
                        LinkTypes::SENT_ARP_REQUEST,
                    );
                }
            }
            // For now we don't do anything with ARP responses (all the data we
            // want is contained in the request), but we could use this to check
            // the validity of our state and log inconsistencies.
            arp::Opcode::Response => {}
        }
    }
}
