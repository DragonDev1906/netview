use crate::raw_socket::RawSocket;

mod raw_socket;
mod protocols {
    mod arp;
    pub use arp::arp;

    mod ethernet;
    pub use ethernet::ethernet;
}

fn main() {
    let mut s = RawSocket::open().unwrap();
    dbg!(&s);
    loop {
        let pkt = s.recv().unwrap();
        dbg!(&pkt.protocol);
        let (payload, eth) = protocols::ethernet(&pkt.data).unwrap();
        match eth.ethertype {
            0x0806 => {
                let (_, arp) = protocols::arp(payload).unwrap();
                // dbg!(&eth);
                // dbg!(&arp);
                println!("{eth} > {arp}");
            }
            _ => {}
        }

        // let ethernet = Ethernet::check(&pkt.data).unwrap();
        // // dbg!(ethernet.dst_mac());
        // // dbg!(ethernet.src_mac());
        // // dbg!(ethernet.vlan_id());
        // // dbg!(ethernet.protocol());
        // // dbg!(ethernet.payload().len());

        // match ethernet.protocol().unwrap() {
        //     Protocol::IPv4 => {}
        //     Protocol::ARP => {
        //         dbg!(&pkt);
        //         protocols::arp(dbg!(ethernet.payload())).unwrap();
        //     }
        //     Protocol::WakeOnLan => {}
        //     Protocol::VlanTaggedFrame => {}
        //     Protocol::IPv6 => {}
        //     Protocol::EthernetFlowControl => {}
        //     Protocol::HomePlugGreenPHY => {}
        //     Protocol::Unknown(_) => {}
        // }

        // if ethernet.protocol().unwrap() == Protocol::ARP {
        //     std::fs::write("testdata/arp.bin", &pkt.data).unwrap();
        //     break;
        // }
    }
}

fn fmt_mac(f: &mut std::fmt::Formatter<'_>, mac: [u8; 6]) -> std::fmt::Result {
    write!(
        f,
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    )
}
