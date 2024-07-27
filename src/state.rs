use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    net::Ipv4Addr,
};

use crate::{
    libc::iface::{Address, IfAddr},
    protocols::{
        self,
        arp::{self, Arp},
        dns::DNS,
        ethernet::Ethernet,
        ipv4::IPv4,
        tcp::TCP,
    },
    MacAddr,
};

#[derive(Debug, Hash, Eq, PartialEq, PartialOrd, Ord, Copy, Clone)]
pub enum Identity {
    Ipv4 { mac: MacAddr, ip: Ipv4Addr },
    // Ipv6 { mac: MacAddr, ip: Ipv6Addr },
    Ipv4Only(Ipv4Addr),
    // Ipv6Only(Ipv6Addr),
    // MacOnly(MacAddr),
}

#[derive(Debug)]
pub enum IdentityWithIfKnowledge {
    Ipv4 {
        mac: MacAddr,
        ip: Ipv4Addr,
        my_mac: bool,
        my_ip: bool,
    },
    Ipv4Only {
        ip: Ipv4Addr,
        my_ip: bool,
    },
}

impl IdentityWithIfKnowledge {
    pub fn new(ident: Identity, my_ifaces: &HashSet<Address>) -> Self {
        match ident {
            Identity::Ipv4 { mac, ip } => Self::Ipv4 {
                mac,
                ip,
                my_mac: my_ifaces.contains(&Address::Mac(mac)),
                my_ip: my_ifaces.contains(&Address::Ipv4(ip)),
            },
            Identity::Ipv4Only(ip) => Self::Ipv4Only {
                ip,
                my_ip: my_ifaces.contains(&Address::Ipv4(ip)),
            },
        }
    }
}

impl Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Identity::Ipv4 { mac, ip } => write!(f, "\x1b[90m{mac}_\x1b[0m{ip}"),
            Identity::Ipv4Only(ip) => ip.fmt(f),
        }
    }
}

impl Display for IdentityWithIfKnowledge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityWithIfKnowledge::Ipv4 { mac, ip, my_ip, .. } => {
                write!(f, "\x1b[90m{mac}_")?;
                if *my_ip {
                    write!(f, "\x1b[36m{ip}\x1b[0m")
                } else {
                    write!(f, "\x1b[0m{ip}")
                }
            }
            IdentityWithIfKnowledge::Ipv4Only { ip, my_ip } => {
                if *my_ip {
                    write!(f, "\x1b[36m{ip}\x1b[0m")
                } else {
                    ip.fmt(f)
                }
            }
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Default)]
pub struct LinkFlag(u16);

impl std::fmt::Debug for LinkFlag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_set();
        if self.0 & Self::SENT_ARP_REQUEST.0 > 0 {
            list.entry(&"ARP");
        }
        if self.0 & Self::SENT_DNS.0 > 0 {
            list.entry(&"DNS");
        }
        list.finish()
    }
}

impl Display for LinkFlag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut prefix = "";
        if self.0 & LinkFlag::SENT_ARP_REQUEST.0 > 0 {
            write!(f, "ARP")?;
            prefix = " ";
        }
        if self.0 & LinkFlag::SENT_DNS.0 > 0 {
            write!(f, "{prefix}DNS")?;
        }
        Ok(())
    }
}

impl LinkFlag {
    pub const SENT_ARP_REQUEST: LinkFlag = LinkFlag(0x0001);
    pub const SENT_DNS: LinkFlag = LinkFlag(0x0002);
}

impl std::ops::BitOr for LinkFlag {
    type Output = LinkFlag;

    fn bitor(self, rhs: Self) -> Self::Output {
        LinkFlag(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for LinkFlag {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Copy, Clone)]
pub enum Protocol {
    GenericTCP(u16),
    // GenericUDP(u16),
    GenericTCPUnknownDir(u16, u16),
}

impl Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::GenericTCP(port) => write!(f, "TCP({port})"),
            // Protocol::GenericUDP(port) => write!(f, "UDP({port})"),
            Protocol::GenericTCPUnknownDir(left, right) => write!(f, "TCP({left}, {right})"),
        }
    }
}

#[derive(Debug, Default)]
pub struct LinkData {
    pub flags: LinkFlag,
    pub protocols: HashSet<Protocol>,
}

/// The data stored for every (MAC+IP) pair
#[derive(Debug, Default)]
pub struct NodeData {
    pub arp_self_request: bool,
    // TODO: Probably makes sense to store the ttl for these (and last accessed time).
    pub dns_requests: HashSet<protocols::dns::Query>,
}

// Put those in a separate module so it's not as easy to use wrong.
mod links {
    use crate::protocols::ethernet::Ethernet;
    use crate::protocols::ipv4::IPv4;

    use super::Identity;

    #[derive(Debug, Hash, PartialEq, Eq, Clone, Copy, PartialOrd, Ord)]
    pub struct LinkKey {
        pub source: Identity,
        pub dest: Identity,
    }

    impl From<(&Ethernet, &IPv4<'_>)> for LinkKey {
        fn from((eth, ip): (&Ethernet, &IPv4)) -> Self {
            LinkKey {
                source: Identity::Ipv4 {
                    mac: eth.src_mac.into(),
                    ip: ip.src_addr,
                },
                dest: Identity::Ipv4 {
                    mac: eth.dst_mac.into(),
                    ip: ip.dst_addr,
                },
            }
        }
    }

    impl LinkKey {
        pub fn reverse(self) -> Self {
            Self {
                source: self.dest,
                dest: self.source,
            }
        }
    }

    #[derive(Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Copy, Clone)]
    pub struct LinkKeyNoDirection(Identity, Identity);

    impl LinkKeyNoDirection {
        pub fn new(a: Identity, b: Identity) -> Self {
            if a < b {
                Self(a, b)
            } else {
                Self(b, a)
            }
        }
        pub fn left(&self) -> Identity {
            self.0
        }
        pub fn right(&self) -> Identity {
            self.1
        }
    }

    impl From<LinkKey> for LinkKeyNoDirection {
        fn from(value: LinkKey) -> Self {
            LinkKeyNoDirection::new(value.source, value.dest)
        }
    }
}

pub use links::{LinkKey, LinkKeyNoDirection};

#[derive(Debug, Default)]
pub struct State {
    // Mapping from MAC or IP to interface name, only contains our own
    // interfaces. It could be useful to store which interface an address
    // belongs to here, but (as far as I know) multiple interfaces can have the
    // same address (e.g. when given by DHCP).
    pub ifaces: HashSet<Address>,
    // All nodes (MAC+IP) we have seen communicate on the network.
    pub nodes: HashMap<Identity, NodeData>,
    pub links: HashMap<LinkKey, LinkData>,
    pub links_no_direction: HashMap<LinkKeyNoDirection, LinkData>,
}

// We likely won't use this in the long term, but it is (often) easier to read
// than Debug.
impl Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.ifaces.len() > 0 {
            writeln!(f, "My Interfaces")?;
        }
        for addr in &self.ifaces {
            writeln!(f, "    {addr:?}")?;
        }
        for (identity, node) in &self.nodes {
            writeln!(f, "{identity:?}")?;
            writeln!(f, "    arp_self_request={}", node.arp_self_request)?;
            for query in &node.dns_requests {
                writeln!(f, "    dns: {query}")?;
            }
        }
        let mut links: Vec<_> = self.links.iter().collect();
        links.sort_by_key(|(&k, _)| k);
        for (key, link) in links {
            writeln!(
                f,
                "{} -> {}: {}",
                IdentityWithIfKnowledge::new(key.source, &self.ifaces),
                IdentityWithIfKnowledge::new(key.dest, &self.ifaces),
                link.flags
            )?;
            for proto in &link.protocols {
                writeln!(f, "    {proto}")?;
            }
        }
        let mut links_no_direction: Vec<_> = self.links_no_direction.iter().collect();
        links_no_direction.sort_by_key(|(&k, _)| k);
        for (key, link) in links_no_direction {
            writeln!(
                f,
                "{} <> {}: {}",
                IdentityWithIfKnowledge::new(key.left(), &self.ifaces),
                IdentityWithIfKnowledge::new(key.right(), &self.ifaces),
                link.flags
            )?;
            for proto in &link.protocols {
                writeln!(f, "    {proto}")?;
            }
        }
        Ok(())
    }
}

impl State {
    fn link(&mut self, key: LinkKey) -> &mut LinkData {
        self.links.entry(key).or_default()
    }
    fn link_no_direction(&mut self, key: LinkKeyNoDirection) -> &mut LinkData {
        self.links_no_direction.entry(key).or_default()
    }
    fn node(&mut self, key: Identity) -> &mut NodeData {
        self.nodes.entry(key).or_default()
    }

    pub fn apply_iface_addrs(&mut self, addrs: &[IfAddr]) {
        for a in addrs {
            self.ifaces.insert(a.addr);
        }
    }

    pub fn apply_generic_tcp(&mut self, eth: &Ethernet, ip: &IPv4<'_>, tcp: &TCP<'_>) {
        // Only add this on the first request (otherwise we don't know who
        // initiated the connection).
        //
        // TODO: We currently don't have a way to store the direction, so we can
        // either store it in both directions (done here), or dtect the
        // direction from the handshake.
        let key = (eth, ip).into();
        if tcp.is_syn() && !tcp.is_ack() {
            // First packet => We know the direction
            let link = self.link(key);
            // We only store the destination port, since the source port is
            // usually generated randomly and thus not useful for analysis.
            link.protocols.insert(Protocol::GenericTCP(tcp.dst_port));
        } else {
            // We don't know the direction. See if we already have it in the
            // directional list, if not: add it
            if self.links.contains_key(&key) || self.links.contains_key(&key.reverse()) {
                return;
            }

            let link = self.link_no_direction(key.into());
            // Since we don't know the direction it is useful to store both ports.
            link.protocols.insert(Protocol::GenericTCPUnknownDir(
                tcp.dst_port.min(tcp.src_port),
                tcp.dst_port.max(tcp.src_port),
            ));
        };
    }

    pub fn apply_arp(&mut self, eth: &Ethernet, arp: &Arp<'_>) {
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
                    self.node(src).arp_self_request = true;
                } else {
                    self.link(LinkKey {
                        source: src,
                        dest: Identity::Ipv4Only(dst_ip.into()),
                    })
                    .flags |= LinkFlag::SENT_ARP_REQUEST;
                }
            }
            // TODO: For now we don't do anything with ARP responses (all the
            // data we want is contained in the request), but we could use this
            // to check the validity of our state and log inconsistencies.
            arp::Opcode::Response => {}
        }
    }

    pub fn apply_dns(&mut self, eth: &Ethernet, ip: &IPv4<'_>, dns: &DNS<'_>) {
        match dns.response {
            false => {
                let key = (eth, ip).into();
                let link = self.link(key);
                link.flags |= LinkFlag::SENT_DNS;

                // TODO: At the moment we don't really care which DNS server is
                // asked which question. That might be an interesting thing to
                // analyze, for example identifying a nodes configuration based
                // on if they distribute DNS requests roughly equally, or to
                // identify applications that use a different DNS configuration
                // than the OS.

                let node = self.node(key.source);
                for q in &dns.questions {
                    node.dns_requests.insert(q.clone());
                }
            }
            true => {
                // TODO: Store dns responses in a (reverse) lookup so we can go
                // from IP to name without sending requests.
            }
        }
    }
}
