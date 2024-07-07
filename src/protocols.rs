// See https://en.wikipedia.org/wiki/Ethernet_frame#Types
#[derive(Debug)]
pub enum Ethertype {
    EtherType(u16),
    // See https://en.wikipedia.org/wiki/IEEE_802.2#LLC_header
    LLC,
}

mod arp;
pub use arp::arp;

mod ethernet;
pub use ethernet::ethernet;

mod ipv4;
pub use ipv4::ipv4;
