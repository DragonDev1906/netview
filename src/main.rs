use std::fmt::{Display, Write};

use hex::ToHex;
use protocols::ipv4::ReconstructedPayload;
use protocols::Ethertype;
use protocols::IpProtocol;
use state::{LinkKey, State};

mod libc {
    //! Functions to interface with the OS using libc.

    // Functions from the C stdlib and relevant types/constants.
    mod c;
    // Safe wrapper around anything related to interfaces.
    pub mod iface;
    // Safe wrapper around raw sockets.
    pub mod raw_socket;
}
mod ifaware;
mod protocols;
mod state;
mod unix {
    //! Functions to interface with the OS using /proc (and others not going
    //! through libc).
    pub mod port2process;
}

use libc::iface::interface_addresses;
use libc::raw_socket::RawSocket;

// About promisceus mode (C): https://stackoverflow.com/questions/114804/reading-from-a-promiscuous-network-device

struct ProtoPrinter(String);

impl ProtoPrinter {
    fn new() -> Self {
        Self(String::new())
    }
    // TODO: Cache this
    fn iface(&mut self, ifindex: u32) -> &mut Self {
        let ifname = libc::iface::index2name(ifindex).unwrap_or_else(|| ifindex.to_string());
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
    fn add_named_data<N: Display>(&mut self, name: N, data: &[u8]) -> &mut Self {
        let prefix = self.prefix();
        write!(
            self.0,
            "{prefix}\x1b[34m{name} \x1b[90m{}\x1b[0m",
            data.encode_hex::<String>()
        )
        .expect("Write to string to not fail");
        self
    }
    fn add_data(&mut self, data: &[u8]) -> &mut Self {
        let prefix = self.prefix();
        write!(
            self.0,
            "{prefix}\x1b[90m{}\x1b[0m",
            data.encode_hex::<String>()
        )
        .expect("Write to string to not fail");
        self
    }
    fn print(&self) {
        println!("{}", self.0)
    }
}

#[derive(Hash, Eq, PartialEq, PartialOrd, Ord, Copy, Clone)]
struct MacAddr([u8; 6]);

impl std::fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_mac(f, self.0)
    }
}

impl Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_mac(f, self.0)
    }
}

impl From<[u8; 6]> for MacAddr {
    fn from(value: [u8; 6]) -> Self {
        Self(value)
    }
}

fn main() {
    let mut state = State::default();
    let mut ipv4_reconstructor = crate::protocols::ipv4::Reconstructor::default();

    let addrs = interface_addresses();
    dbg!(&addrs);
    state.overwrite_iface_addrs(addrs);

    let mut s = RawSocket::open().unwrap();
    dbg!(&s);

    // Read the current port:process mappings just after we opened the socket.
    state.update_port2process();

    loop {
        let pkt = s.recv().unwrap();
        let (payload, eth) = protocols::ethernet(&pkt.data).unwrap();

        let mut pp = ProtoPrinter::new();
        pp.iface(pkt.ifindex);
        pp.add(ifaware::ethernet(&eth, &state.ifaces));

        match eth.ethertype {
            Ethertype::EtherType(0x0806) => {
                let (_, arp) = protocols::arp(payload).unwrap();
                pp.add_named(eth.ethertype, &arp);
                state.apply_arp(&eth, &arp);
            }
            Ethertype::EtherType(0x0800) => {
                let (payload, ipv4) = protocols::ipv4(payload).unwrap();
                pp.add_named(eth.ethertype, ifaware::ipv4(&ipv4, &state.ifaces));

                let link = (&eth, &ipv4).into();
                match ipv4_reconstructor.reconstruct(&ipv4, payload) {
                    ReconstructedPayload::NotFragmented(payload) => {
                        handle_ip(&mut pp, &mut state, link, ipv4.protocol, payload)
                    }
                    ReconstructedPayload::Finished(payload) => {
                        handle_ip(&mut pp, &mut state, link, ipv4.protocol, &payload)
                    }
                    ReconstructedPayload::Incomplete | ReconstructedPayload::MissingStart => {
                        pp.add_named_data(ipv4.protocol, payload);
                    }
                }
            }
            Ethertype::EtherType(0x86dd) => {
                let (payload, ipv6) = protocols::ipv6(payload).unwrap();
                pp.add_named(eth.ethertype, &ipv6);
                let link = (&eth, &ipv6).into();
                // TODO: Reconstruct IPv6
                match ipv6.fragment_extension {
                    Some(ext) if ext.more_fragments => {
                        pp.add_data(payload);
                    }
                    None | Some(_) => {
                        handle_ip(&mut pp, &mut state, link, ipv6.next_header, payload)
                    }
                }
            }
            Ethertype::EtherType(_) => {
                pp.add_named_data(eth.ethertype, payload);
            }
            Ethertype::LLC => {
                pp.add_named_data("LLC", payload);
            }
        }
        pp.print();
        // println!("{state}");
    }
}

// Expects reconstruted payload
fn handle_ip(
    pp: &mut ProtoPrinter,
    state: &mut State,
    link: LinkKey,
    protocol: IpProtocol,
    payload: &[u8],
) {
    match protocol.0 {
        0x06 => {
            let (payload, tcp) = protocols::tcp(payload).unwrap();
            // Apply the tcp first, that way the first message can already
            // display the process name.
            state.apply_generic_tcp(link, &tcp);
            // TODO: ifaware::tcp doesn't work for IPv6
            pp.add_named(protocol, ifaware::tcp(&tcp, &state.port2process));
            pp.add_data(payload);
        }
        0x11 => handle_udp(pp, state, link, protocol, payload),
        _ => {
            pp.add_named_data(protocol, payload);
        }
    }
}

fn handle_udp(
    pp: &mut ProtoPrinter,
    state: &mut State,
    link: LinkKey,
    protocol: IpProtocol,
    payload: &[u8],
) {
    let (payload, udp) = protocols::udp(payload).unwrap();
    pp.add_named(protocol, &udp);

    // TODO: For now we only decode for the well known ports, instead of trying
    // different protocols when the normal one didn't work.

    match (udp.dst_port, udp.src_port) {
        (53, _) | (_, 53) => match protocols::dns(payload) {
            Ok((_, dns)) => {
                pp.add_named("DNS", &dns);
                state.apply_dns(link, &dns);
            }
            Err(_) => {
                pp.add_data(payload);
            }
        },
        (_, _) => {
            pp.add_data(payload);
        }
    }
}

fn fmt_mac(f: &mut std::fmt::Formatter<'_>, mac: [u8; 6]) -> std::fmt::Result {
    write!(
        f,
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    )
}
