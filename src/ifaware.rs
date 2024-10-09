use std::{
    collections::HashMap,
    fmt::{Display, Formatter},
    net::Ipv4Addr,
};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::CDisplay,
    libc::iface::{Address, IfAddr},
    protocols::{ethernet::Ethernet, ipv4::IPv4, tcp::TCP, udp::UDP},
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

impl CDisplay<&Config> for IdentityWithIf {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityWithIf::Ipv4 {
                mac, ip, ip_kind, ..
            } => {
                write!(f, "{}{mac}_", c.color.less_important())?;
                highlight_address(f, c, *ip_kind, ip)?;
                write!(f, "{}", c.color.reset())
            }
            IdentityWithIf::Ipv4Only { ip, ip_kind } => {
                highlight_address(f, c, *ip_kind, ip)?;
                write!(f, "{}", c.color.reset())
            }
        }
    }
}

#[derive(Debug, Copy, Clone)]
pub struct EthernetWithIf<'a> {
    pub eth: &'a Ethernet,
    src_kind: AddressKind,
    dst_kind: AddressKind,
}

pub fn ethernet<'a, 'b>(eth: &'a Ethernet, ifaces: &'_ [IfAddr]) -> EthernetWithIf<'a> {
    EthernetWithIf {
        eth,
        src_kind: ethkind(eth.src_mac, ifaces),
        dst_kind: ethkind(eth.dst_mac, ifaces),
    }
}

impl CDisplay<&Config> for EthernetWithIf<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if c.vis.ethernet >= DetailLevel::Minimal {
            highlight_address(f, c, self.src_kind, self.eth.src_mac)?;
            write!(f, "{}->", c.color.syntax())?;
            highlight_address(f, c, self.dst_kind, self.eth.dst_mac)?;
            write!(f, "{}", c.color.reset())?;
        }
        if c.vis.ethernet >= DetailLevel::Details {
            self.eth.fmt_details(f)?;
        }
        Ok(())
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
    config: &Config,
    kind: AddressKind,
    addr: A,
) -> std::fmt::Result {
    let color = match kind {
        AddressKind::Other => config.color.addr_inet(),
        AddressKind::Local => config.color.addr_local(),
        AddressKind::Mine => config.color.addr_mine(),
        AddressKind::Broadcast => config.color.addr_broadcast(),
    };
    write!(f, "{color}{addr}")
}

impl CDisplay<&Config> for Ipv4WithIf<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if c.vis.ip >= DetailLevel::Minimal {
            highlight_address(f, c, self.src_kind, self.ip.src_addr)?;
            write!(f, "{}->", c.color.syntax())?;
            highlight_address(f, c, self.dst_kind, self.ip.dst_addr)?;
            c.color.reset().fmt(f)?;
        }

        if c.vis.ip >= DetailLevel::Details {
            self.ip.fmt_details(c, f)?;
        }
        Ok(())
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

impl CDisplay<&Config> for TcpWithProcess<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if c.vis.transport_layer >= DetailLevel::Minimal {
            self.tcp.src_port.fmt(f)?;
            if let Some(process) = &self.src_process {
                write!(
                    f,
                    "({}{}{}[{}]{})",
                    c.color.process(),
                    process.name,
                    c.color.pid(),
                    process.pid,
                    c.color.reset(),
                )?;
            }
            write!(
                f,
                "{}->{}{}",
                c.color.syntax(),
                c.color.reset(),
                self.tcp.dst_port
            )?;
            if let Some(process) = &self.dst_process {
                write!(
                    f,
                    "({}{}{}[{}]{})",
                    c.color.process(),
                    process.name,
                    c.color.pid(),
                    process.pid,
                    c.color.reset(),
                )?;
            }
        }
        if c.vis.transport_layer >= DetailLevel::Details {
            write!(f, " ")?;
            self.tcp.fmt_details(c, f)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct UdpWithProcess<'a> {
    pub udp: &'a UDP,
    pub src_process: Option<Process>,
    pub dst_process: Option<Process>,
}

pub fn udp<'a>(udp: &'a UDP, port2process: &HashMap<Port, Process>) -> UdpWithProcess<'a> {
    UdpWithProcess {
        udp,
        src_process: port2process.get(&Port::UDP(udp.src_port)).cloned(),
        dst_process: port2process.get(&Port::UDP(udp.dst_port)).cloned(),
    }
}

impl CDisplay<&Config> for UdpWithProcess<'_> {
    fn cfmt(&self, c: &Config, f: &mut Formatter<'_>) -> std::fmt::Result {
        if c.vis.transport_layer >= DetailLevel::Minimal {
            self.udp.src_port.fmt(f)?;
            if let Some(process) = &self.src_process {
                write!(
                    f,
                    "({}{}{}[{}]{})",
                    c.color.process(),
                    process.name,
                    c.color.pid(),
                    process.pid,
                    c.color.reset(),
                )?;
            }
            write!(
                f,
                "{}->{}{}",
                c.color.syntax(),
                c.color.reset(),
                self.udp.dst_port
            )?;
            if let Some(process) = &self.dst_process {
                write!(
                    f,
                    "({}{}{}[{}]{})",
                    c.color.process(),
                    process.name,
                    c.color.pid(),
                    process.pid,
                    c.color.reset(),
                )?;
            }
        }
        Ok(())
    }
}
