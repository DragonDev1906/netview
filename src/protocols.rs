// See https://en.wikipedia.org/wiki/Ethernet_frame#Types
#[derive(Debug)]
pub enum Ethertype {
    EtherType(u16),
    // See https://en.wikipedia.org/wiki/IEEE_802.2#LLC_header
    LLC,
}

macro_rules! module {
    (_) => {};
    ($module:ident) => {
        mod $module;
        pub use $module::$module;
    };
}

macro_rules! protocols {
    (
        $((
            $name:literal
            $(, mod $module:ident)?
            $(, ethertype=$ethertype:tt)?
            $(,)?
        )),*
        $(,)?
    ) => {
        $($(
            module!($module);
        )?)*

        impl std::fmt::Display for Ethertype {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
    };
}

protocols![
    ("Ethernet", mod ethernet),
    ("IPv4", mod ipv4, ethertype=0x0800),
    ("ARP", mod arp, ethertype=0x0806),
    ("Wake on Lan", ethertype=0x0842),
    ("Cisco Discovery Protocol", ethertype=0x2000),
    ("Stream Reservation Protocol", ethertype=0x22ea),
    ("AVTP", ethertype=0x22f0), // Audio Video Transport Protocol
    ("IPv6", ethertype=0x86dd),
    ("EAP over LAN", ethertype=0x888e), // Extensible Authentication Protocol, https://en.wikipedia.org/wiki/IEEE_802.1X
    ("HomePlug", ethertype=0x88e1),
    ("Mediaxtream", ethertype=0x8912),
    ("TCP", mod tcp),
];
