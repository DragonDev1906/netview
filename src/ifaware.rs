use std::{collections::HashMap, fmt::Display, net::Ipv4Addr};

use crate::{
    libc::iface::{Address, IfAddr},
    protocols::{ethernet::Ethernet, ipv4::IPv4, tcp::TCP},
    state::Identity,
    unix::port2process::{Port, Process},
    MacAddr,
};

#[derive(Debug)]
pub enum IdentityWithIf {
    Ipv4 {
        mac: MacAddr,
        ip: Ipv4Addr,
        ip_kind: AddressKind,
    },
    Ipv4Only {
        ip: Ipv4Addr,
        ip_kind: AddressKind,
    },
}

pub fn identity(ident: Identity, ifaces: &[IfAddr]) -> IdentityWithIf {
    match ident {
        Identity::Ipv4 { mac, ip } => IdentityWithIf::Ipv4 {
            mac,
            ip,
            ip_kind: ipv4kind(ip, ifaces),
        },
        Identity::Ipv6 { .. } => todo!(),
        Identity::Ipv4Only(ip) => IdentityWithIf::Ipv4Only {
            ip,
            ip_kind: ipv4kind(ip, ifaces),
        },
    }
}

impl Display for IdentityWithIf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityWithIf::Ipv4 {
                mac, ip, ip_kind, ..
            } => {
                write!(f, "\x1b[90m{mac}_")?;
                highlight_address(f, *ip_kind, ip)?;
                write!(f, "\x1b[0m")
            }
            IdentityWithIf::Ipv4Only { ip, ip_kind } => {
                highlight_address(f, *ip_kind, ip)?;
                write!(f, "\x1b[0m")
            }
        }
    }
}

#[derive(Debug)]
pub struct EthernetWithIf<'a> {
    pub eth: &'a Ethernet,
    src_kind: AddressKind,
    dst_kind: AddressKind,
}

pub fn ethernet<'a>(eth: &'a Ethernet, ifaces: &[IfAddr]) -> EthernetWithIf<'a> {
    EthernetWithIf {
        eth,
        src_kind: ethkind(eth.src_mac, ifaces),
        dst_kind: ethkind(eth.dst_mac, ifaces),
    }
}

impl core::fmt::Display for EthernetWithIf<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        highlight_address(f, self.src_kind, self.eth.src_mac)?;
        write!(f, "\x1b[90m->")?;
        highlight_address(f, self.dst_kind, self.eth.dst_mac)?;
        write!(f, "\x1b[0m")?;

        self.eth.fmt_details(f)
    }
}

#[derive(Debug)]
pub struct Ipv4WithIf<'a> {
    pub ip: &'a IPv4<'a>,
    pub src_kind: AddressKind,
    pub dst_kind: AddressKind,
}

// Sorted by importance
#[derive(Debug, PartialEq, PartialOrd, Eq, Ord, Copy, Clone)]
pub enum AddressKind {
    Other,     // Any other address
    Local,     // Someone on my subnet has that address
    Mine,      // I have that address
    Broadcast, // Broadcast of my subnet
}

fn ipv4kind_inner(address: Ipv4Addr, ifaddr: &IfAddr) -> AddressKind {
    if let Address::Ipv4 { addr, netmask } = ifaddr.addr {
        if address == addr {
            AddressKind::Mine
        } else if (address | netmask).is_broadcast() {
            AddressKind::Broadcast
        } else if address & netmask == addr & netmask {
            AddressKind::Local
        } else {
            AddressKind::Other
        }
    } else {
        AddressKind::Other
    }
}
fn ipv4kind(ip: Ipv4Addr, ifaces: &[IfAddr]) -> AddressKind {
    let mut kind = AddressKind::Other;
    for iface in ifaces {
        kind = kind.max(ipv4kind_inner(ip, iface));
    }
    kind
}
fn ethkind_inner(address: MacAddr, ifaddr: &IfAddr) -> AddressKind {
    if let Address::Mac { addr } = ifaddr.addr {
        if address == addr {
            AddressKind::Mine
        } else if address.0 == [0xff; 6] {
            AddressKind::Broadcast
        } else {
            AddressKind::Other
        }
    } else {
        AddressKind::Other
    }
}
fn ethkind(address: MacAddr, ifaces: &[IfAddr]) -> AddressKind {
    let mut kind = AddressKind::Other;
    for iface in ifaces {
        kind = kind.max(ethkind_inner(address, iface));
    }
    kind
}

// Note: This does highlight the case when we receive something on the wrong
// interface, as this code is (currently) not aware of which interface this
// address was received on. Might be worth adding that functionality though.
pub fn ipv4<'a>(ip: &'a IPv4, ifaces: &[IfAddr]) -> Ipv4WithIf<'a> {
    Ipv4WithIf {
        ip,
        src_kind: ipv4kind(ip.src_addr, ifaces),
        dst_kind: ipv4kind(ip.dst_addr, ifaces),
    }
}

fn highlight_address<A: Display>(
    f: &mut std::fmt::Formatter<'_>,
    kind: AddressKind,
    addr: A,
) -> std::fmt::Result {
    match kind {
        AddressKind::Other => write!(f, "\x1b[0m{}", addr),
        AddressKind::Local => write!(f, "\x1b[95m{}", addr),
        AddressKind::Mine => write!(f, "\x1b[93m{}", addr),
        AddressKind::Broadcast => write!(f, "\x1b[96m{}", addr),
    }
}

impl core::fmt::Display for Ipv4WithIf<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        highlight_address(f, self.src_kind, self.ip.src_addr)?;
        write!(f, "\x1b[90m->")?;
        highlight_address(f, self.dst_kind, self.ip.dst_addr)?;
        write!(f, "\x1b[0m")?;

        self.ip.fmt_details(f)
    }
}

#[derive(Debug)]
pub struct TcpWithProcess<'a> {
    pub tcp: &'a TCP<'a>,
    pub src_process: Option<Process>,
    pub dst_process: Option<Process>,
}

// TODO: Doesn't work for IPv6, linux seems to distinguish between tcp on IPv4
// and IPv6
pub fn tcp<'a>(tcp: &'a TCP<'_>, port2process: &HashMap<Port, Process>) -> TcpWithProcess<'a> {
    TcpWithProcess {
        tcp,
        src_process: port2process.get(&Port::TCP(tcp.src_port)).cloned(),
        dst_process: port2process.get(&Port::TCP(tcp.dst_port)).cloned(),
    }
}

impl core::fmt::Display for TcpWithProcess<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.tcp.src_port.fmt(f)?;
        if let Some(process) = &self.src_process {
            write!(
                f,
                "(\x1b[92m{}\x1b[90m[{}]\x1b[0m)",
                process.name, process.pid
            )?;
        }
        write!(f, "\x1b[90m->\x1b[0m{}", self.tcp.dst_port)?;
        if let Some(process) = &self.dst_process {
            write!(
                f,
                "(\x1b[92m{}\x1b[90m[{}]\x1b[0m)",
                process.name, process.pid
            )?;
        }
        write!(f, " ")?;

        self.tcp.fmt_details(f)
    }
}
