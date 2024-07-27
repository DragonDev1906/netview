use std::{collections::HashSet, fmt::Display, net::Ipv4Addr};

use crate::{
    libc::iface::Address,
    protocols::{ethernet::Ethernet, ipv4::IPv4},
    state::Identity,
    MacAddr,
};

#[derive(Debug)]
pub enum IdentityWithIf {
    Ipv4 {
        mac: MacAddr,
        ip: Ipv4Addr,
        my_ip: bool,
    },
    Ipv4Only {
        ip: Ipv4Addr,
        my_ip: bool,
    },
}

pub fn identity(ident: Identity, my_ifaces: &HashSet<Address>) -> IdentityWithIf {
    match ident {
        Identity::Ipv4 { mac, ip } => IdentityWithIf::Ipv4 {
            mac,
            ip,
            my_ip: my_ifaces.contains(&Address::Ipv4(ip)),
        },
        Identity::Ipv4Only(ip) => IdentityWithIf::Ipv4Only {
            ip,
            my_ip: my_ifaces.contains(&Address::Ipv4(ip)),
        },
    }
}

impl Display for IdentityWithIf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityWithIf::Ipv4 { mac, ip, my_ip, .. } => {
                write!(f, "\x1b[90m{mac}_")?;
                if *my_ip {
                    write!(f, "\x1b[36m{ip}\x1b[0m")
                } else {
                    write!(f, "\x1b[0m{ip}")
                }
            }
            IdentityWithIf::Ipv4Only { ip, my_ip } => {
                if *my_ip {
                    write!(f, "\x1b[36m{ip}\x1b[0m")
                } else {
                    ip.fmt(f)
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct EthernetWithIf<'a> {
    pub eth: &'a Ethernet,
    my_src: bool,
    my_dst: bool,
}

pub fn ethernet<'a>(eth: &'a Ethernet, my_ifaces: &HashSet<Address>) -> EthernetWithIf<'a> {
    let my_src = my_ifaces.contains(&Address::Mac(eth.src_mac));
    let my_dst = my_ifaces.contains(&Address::Mac(eth.dst_mac));
    EthernetWithIf {
        eth,
        my_src,
        my_dst,
    }
}

impl core::fmt::Display for EthernetWithIf<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.my_src {
            write!(f, "\x1b[36m{}", self.eth.src_mac)?;
        } else {
            self.eth.src_mac.fmt(f)?;
        }
        write!(f, "\x1b[90m->")?;
        if self.my_dst {
            write!(f, "\x1b[36m{}\x1b[0m", self.eth.dst_mac)?;
        } else {
            write!(f, "\x1b[0m{}", self.eth.dst_mac)?;
        }

        self.eth.fmt_details(f)
    }
}

#[derive(Debug)]
pub struct Ipv4WithIf<'a> {
    pub ip: &'a IPv4<'a>,
    pub my_src: bool,
    pub my_dst: bool,
}

pub fn ipv4<'a>(ip: &'a IPv4, my_ifaces: &HashSet<Address>) -> Ipv4WithIf<'a> {
    let my_src = my_ifaces.contains(&Address::Ipv4(ip.src_addr));
    let my_dst = my_ifaces.contains(&Address::Ipv4(ip.dst_addr));
    Ipv4WithIf { ip, my_src, my_dst }
}

impl core::fmt::Display for Ipv4WithIf<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.my_src {
            write!(f, "\x1b[36m{}", self.ip.src_addr)?;
        } else {
            self.ip.src_addr.fmt(f)?;
        }
        write!(f, "\x1b[90m->")?;
        if self.my_dst {
            write!(f, "\x1b[36m{}\x1b[0m", self.ip.dst_addr)?;
        } else {
            write!(f, "\x1b[0m{}", self.ip.dst_addr)?;
        }

        self.ip.fmt_details(f)
    }
}
