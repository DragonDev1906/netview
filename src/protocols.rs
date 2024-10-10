use std::fmt::{Display, Formatter};

// See https://en.wikipedia.org/wiki/Ethernet_frame#Types
#[derive(Debug, Copy, Clone)]
pub enum Ethertype {
    EtherType(u16),
    // See https://en.wikipedia.org/wiki/IEEE_802.2#LLC_header
    LLC,
}

// See https://en.wikipedia.org/wiki/List_of_IP_protocol_numbers
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct IpProtocol(pub u8);

macro_rules! protocols {
    (
        $((
            $name:literal
            $(, mod $module:ident)?
            $(, ethertype=$ethertype:tt)?
            $(, ipprotocol=$ipprotocol:tt)?
            $(,)?
        )),*
        $(,)?
    ) => {
        $($(
            pub mod $module;
            pub use $module::$module;
        )?)*

        impl Display for Ethertype {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                let s = match self {
                    Ethertype::EtherType(ty) => match ty {
                        $($(
                            $ethertype => $name,
                        )?)*
                        x => return write!(f, "{x}"),
                    },
                    Ethertype::LLC => "LLC",
                };
                write!(f, "{s}")
            }
        }

        impl Display for IpProtocol {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                let s = match self.0 {
                    $($(
                        $ipprotocol => $name,
                    )?)*
                    x => return write!(f, "{x}"),
                };
                write!(f, "{s}")
            }
        }
    };
}

protocols![
    ("Ethernet", mod ethernet),
    ("IPv4", mod ipv4, ethertype=0x0800),
    ("ARP", mod arp, ethertype=0x0806),
    ("Wake-on-Lan", ethertype=0x0842),
    ("Cisco-Discovery-Protocol", ethertype=0x2000),
    ("Stream-Reservation-Protocol", ethertype=0x22ea),
    ("AVTP", ethertype=0x22f0), // Audio Video Transport Protocol
    ("IPv6", mod ipv6, ethertype=0x86dd),
    ("EAP-over-LAN", ethertype=0x888e), // Extensible Authentication Protocol, https://en.wikipedia.org/wiki/IEEE_802.1X
    ("HomePlug", ethertype=0x88e1),
    ("Mediaxtream", ethertype=0x8912),
    ("TCP", mod tcp, ipprotocol=0x06),
    ("UDP", mod udp, ipprotocol=0x11),
    ("DNS", mod dns), //UDP 53
    ("TLS", mod tls13), //TCP 443 (and many others)
    ("IPv6-Route", ipprotocol=0x2b),
    ("IPv6-Frag", ipprotocol=0x2c),
    ("IP6-Auth", ipprotocol=0x33),
    ("IP6-ESP", ipprotocol=0x32),
    ("IPv6-ICMP ", ipprotocol=0x3a),
    ("No-Next-Header", ipprotocol=0x3b),
    ("IPv6-Mobility ", ipprotocol=0x87),
];
