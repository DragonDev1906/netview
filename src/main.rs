use std::fmt::{Display, Write};

use hex::ToHex;
use protocols::Ethertype;

use crate::raw_socket::RawSocket;

mod iface;
mod protocols;
mod raw_socket;

struct ProtoPrinter(String);

impl ProtoPrinter {
    fn new() -> Self {
        Self(String::new())
    }
    fn iface(&mut self, ifindex: u32) -> &mut Self {
        let ifname = iface::index2name(ifindex).unwrap_or_else(|| ifindex.to_string());
        write!(self.0, "\x1b[1;92m{ifname}\t\x1b[0m").expect("Write to string to not fail");
        self
    }
    fn prefix(&self) -> &'static str {
        if self.0.is_empty() {
            ""
        } else {
            " "
        }
    }
    fn add<T: Display>(&mut self, p: T) -> &mut Self {
        let prefix = self.prefix();
        write!(self.0, "{prefix}{p}").expect("Write to string to not fail");
        self
    }
    fn add_named<N: Display, T: Display>(&mut self, name: N, p: T) -> &mut Self {
        let prefix = self.prefix();
        write!(self.0, "{prefix}\x1b[34m{name}\x1b[0m {p}").expect("Write to string to not fail");
        self
    }
    fn print(&self) {
        println!("{}", self.0)
    }
}

fn main() {
    let mut s = RawSocket::open().unwrap();
    dbg!(&s);
    loop {
        let pkt = s.recv().unwrap();
        // dbg!(&pkt.protocol);
        let (payload, eth) = protocols::ethernet(&pkt.data).unwrap();

        let mut pp = ProtoPrinter::new();
        pp.iface(pkt.ifindex);

        match eth.ethertype {
            Ethertype::EtherType(0x0806) => {
                let (_, arp) = protocols::arp(payload).unwrap();
                pp.add(&eth).add_named(eth.ethertype, &arp);
            }
            Ethertype::EtherType(0x0800) => {
                let (payload, ipv4) = protocols::ipv4(payload).unwrap();
                pp.add(&eth)
                    .add_named(eth.ethertype, &ipv4)
                    .add_named(ipv4.protocol, payload.encode_hex::<String>());
            }
            Ethertype::EtherType(_) => {
                pp.add(&eth)
                    .add_named(eth.ethertype, payload.encode_hex::<String>());
            }
            Ethertype::LLC => {
                pp.add(&eth)
                    .add_named("LLC", payload.encode_hex::<String>());
            }
        }
        pp.print();
    }
}

fn fmt_mac(f: &mut std::fmt::Formatter<'_>, mac: [u8; 6]) -> std::fmt::Result {
    write!(
        f,
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    )
}
