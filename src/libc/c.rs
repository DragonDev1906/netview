// Everything needed to interface with libc: extern functions, constants, types.

use std::ffi::{c_char, c_void};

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
    pub fn if_indextoname(ifindex: u32, ifname: *mut u8) -> *const u8;
    pub fn getifaddrs(ifaddrs: *mut *mut IfAddrs) -> i32;
    pub fn freeifaddrs(ifaddrs: *mut IfAddrs);

    pub fn ioctl(fd: i32, op: i32, ...) -> i32;
    pub fn signal(sig: i32, handler: extern "C" fn(i32)) -> i32;
}

pub const IF_NAMESIZE: usize = 16; // From the C header

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_PACKET: u16 = 17;
// pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: u16 = 3;
pub const ETH_P_ALL: u16 = 0x0003;

pub const TIOCGWINSZ: u16 = 0x5413;

#[derive(Debug)]
#[repr(C)]
pub struct IfAddrs {
    pub next: *mut IfAddrs,
    pub name: *mut c_char,
    pub flags: u32,
    pub addr: *mut SockAddr,
    pub netmask: *mut SockAddr,
    // Union "Broadcast address of interface", "Point-to-point destination address"
    pub ifu: *mut SockAddr,
    pub data: *mut c_void,
}

#[derive(Debug)]
#[repr(C)]
pub struct SockAddr {
    pub family: u16,
    // Rest of this struct depends on family (effectively a union)
}

#[derive(Debug)]
#[repr(C)]
pub struct SockAddrInet4 {
    pub family: u16,
    pub port: u16, // Whatever that is
    pub addr: [u8; 4],
}

#[derive(Debug)]
#[repr(C)]
pub struct SockAddrInet6 {
    pub family: u16,
    pub port: u16, // Whatever that is
    pub flowinfo: u32,
    pub addr: [u8; 16],
    pub scopeid: u32,
}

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

#[derive(Default, Debug)]
#[repr(C)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16, /* unused */
    pub ws_ypixel: u16, /* unused */
}
