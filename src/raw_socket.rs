//! Rust-wrapper for a Raw-socket

use std::{fmt::Debug, io};

use libc::SockAddrLL;

mod libc {
    #[derive(Default, Debug)]
    #[repr(C)]
    pub struct SockAddrLL {
        pub family: u16,   // Always AF_PACKET
        pub protocol: u16, // Physical-layer protocol
        pub ifindex: u32,  // Interface number
        pub hatype: u16,   // ARP hardware type
        pub pkttype: u8,   // Packet type
        pub halen: u8,     // Length of address
        pub addr: [u8; 8], // Physical-layer address
    }

    extern "C" {
        pub fn __errno_location() -> *mut i32;
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn close(filedes: i32) -> i32;
        pub fn recvfrom(
            sockfd: i32,
            buf: *mut u8,
            len: usize,
            flags: i32,
            src_addr: *mut SockAddrLL, // Nullable (Can be a different layout for non-raw sockets)
            addrlen: *mut u32,         // Nullable
        ) -> isize;

    }
}

const AF_PACKET: u16 = 17;
// const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: u16 = 3;
const ETH_P_ALL: u16 = 0x0003;

/// Helper function for reading (and resetting) the error after a call to libc.
fn errno_read_and_reset() -> io::Error {
    let code = unsafe {
        let errno = libc::__errno_location();
        if errno.is_null() {
            panic!("Could not read errno")
        }
        let ret = *errno;
        *errno = 0;
        ret
    };
    io::Error::from_raw_os_error(code)
}

#[derive(Debug)]
#[repr(C)]
#[non_exhaustive]
pub enum PacketType {
    Host = 0,      // To us
    Broadcast = 1, // To all
    Multicast = 2, // To group
    OtherHost = 3, // To someone else
    Outgoing = 4,  // From us
    Loopback = 5,
    FastRoute = 6,
}

impl PacketType {
    const MAX: u8 = 6;
}

#[derive(Debug)]
pub struct InvalidPacketType(#[allow(dead_code)] pub u8);

impl TryFrom<u8> for PacketType {
    type Error = InvalidPacketType;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(PacketType::Host),
            1 => Ok(PacketType::Broadcast),
            2 => Ok(PacketType::Multicast),
            3 => Ok(PacketType::OtherHost),
            4 => Ok(PacketType::Outgoing),
            5 => Ok(PacketType::Loopback),
            6 => Ok(PacketType::FastRoute),
            v => Err(InvalidPacketType(v)),
        }
    }
}

#[derive(Copy, Clone)]
pub struct HardwareAddressType(u16);

impl Debug for HardwareAddressType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HardwareAddressType")
            .field(match &self.0 {
                0 => &"Netrom",
                1 => &"Ether",
                2 => &"EEther",
                3 => &"AX24",
                4 => &"Pronet",
                5 => &"Chaos",
                6 => &"IEEE802",
                7 => &"Arcnet",
                8 => &"Appletlk",
                15 => &"DLCI",
                19 => &"ATM",
                23 => &"Metricom",
                24 => &"IEEE1394",
                27 => &"EUI64",
                32 => &"InfiniBand",
                v => v,
            })
            .finish()
    }
}

// Unfortunately we have to choose betwen using an enum or using ony 2 bytes.
// I've chosen the enum because it is easier to use and the size doesn't matter
// much.
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum Protocol {
    IPv4,
    ARP,
    WakeOnLan,
    VlanTaggedFrame,
    IPv6,
    EthernetFlowControl,
    HomePlugGreenPHY,
    Unknown(#[allow(dead_code)] u16),
}

impl From<u16> for Protocol {
    fn from(value: u16) -> Self {
        match value {
            0x0800 => Protocol::IPv4,
            0x0806 => Protocol::ARP,
            0x0842 => Protocol::WakeOnLan,
            0x8100 => Protocol::VlanTaggedFrame,
            0x86DD => Protocol::IPv6,
            0x8808 => Protocol::EthernetFlowControl,
            0x88E1 => Protocol::HomePlugGreenPHY,
            v => Protocol::Unknown(v),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct Packet {
    // See https://en.wikipedia.org/wiki/EtherType
    pub protocol: Protocol,          // Physical-layer protocol
    pub ifindex: u32,                // Interface number
    pub hatype: HardwareAddressType, // ARP hardware type
    pub pkttype: PacketType,         // Packet type
    pub src_mac: [u8; 6],            // Physical-layer address
    pub data: Vec<u8>,
}

macro_rules! from_be {
    ($value:expr) => {{
        #[cfg(target_endian = "big")]
        {
            $value
        }
        #[cfg(not(target_endian = "big"))]
        {
            $value.swap_bytes()
        }
    }};
}

#[derive(Debug)]
pub struct RawSocket {
    fd: i32,
}

impl RawSocket {
    pub fn open() -> io::Result<Self> {
        let protocol = ETH_P_ALL.to_be().into();
        // When using SOCK_DGRAM we don't know the destination MAC (relevant in
        // promisceus mode).
        let fd = unsafe { libc::socket(AF_PACKET.into(), SOCK_RAW.into(), protocol) };
        if fd < 0 {
            Err(errno_read_and_reset())
        } else {
            Ok(Self { fd })
        }
    }

    // Strictly speaking we don't need self to be mutable, but it makes
    // semantically more sense, as we're mutating the underlying resource.
    pub fn recv(&mut self) -> io::Result<Packet> {
        // Not sure if that's a good size. Normal packets should be less than
        // 1600 bytes, if the network uses jumbopackets this is too low.
        const RECV_BUF_SIZE: usize = 1600;
        let mut buf = [0u8; RECV_BUF_SIZE];
        let mut src_addr = SockAddrLL::default();
        // let buf_ptr = &mut buf;
        let bytes_received = unsafe {
            libc::recvfrom(
                self.fd,
                buf.as_mut_ptr(),
                buf.len(),
                0,
                &mut src_addr,
                &mut (std::mem::size_of::<SockAddrLL>() as u32),
            )
        };
        if bytes_received < 0 {
            return Err(errno_read_and_reset());
        }
        let data = &buf[..bytes_received as usize];

        // Sanity check
        assert_eq!(src_addr.family, AF_PACKET);
        assert!(src_addr.pkttype <= PacketType::MAX);

        Ok(Packet {
            protocol: from_be!(src_addr.protocol).into(),
            ifindex: src_addr.ifindex,
            hatype: HardwareAddressType(src_addr.hatype),
            pkttype: src_addr.pkttype.try_into().unwrap(),
            src_mac: match src_addr.halen {
                6 => src_addr.addr[..6].try_into().unwrap(),
                l => panic!("Unsupported physical-address length: {l}"),
            },
            data: data.to_vec(),
        })
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        let res = unsafe { libc::close(self.fd) };
        if res != 0 {
            // Drop doesn't have a way to handle failiures, so we just log it
            println!(
                "WARN: RawSocket::drop returned error while closing: {}",
                errno_read_and_reset()
            )
        }
    }
}
