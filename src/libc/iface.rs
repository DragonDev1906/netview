use std::{
    ffi::{CStr, OsString},
    ptr::null_mut,
};

use crate::{
    libc::c::{AF_INET, AF_INET6, AF_PACKET},
    MacAddr,
};

use super::c::{
    freeifaddrs, getifaddrs, if_indextoname, IfAddrs, SockAddrInet4, SockAddrInet6, SockAddrLL,
    IF_NAMESIZE,
};

pub fn index2name(ifindex: u32) -> Option<String> {
    let mut buf = vec![0; IF_NAMESIZE];
    let ret = unsafe { if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ret.is_null() {
        None
    } else {
        // There are probably better ways, but this works
        for i in 0..buf.len() {
            if buf[i] == 0 {
                buf.truncate(i);
                break;
            }
        }
        Some(String::from_utf8(buf).expect("iface name to be valid UTF-8"))
    }
}

// TODO: The OS could give us null pointers, we don't want UB in that case.
pub fn interface_addresses() -> Vec<IfAddr> {
    // Get the data from libc
    let linked_list = IfAddrsList::get();

    let mut out = vec![];

    // Iterate through the linked list we got and copy/convert
    // everything we need into Rust types.
    let mut current = linked_list.if_addr;
    while !current.is_null() {
        let c = unsafe { current.as_ref() }.unwrap();
        current = c.next;
        let name = unsafe { CStr::from_ptr(c.name) };
        let name = name.to_str().unwrap().to_owned();
        let family = unsafe { (*c.addr).family };
        let addr = match family {
            AF_INET => {
                let addr = unsafe { (c.addr as *const SockAddrInet4).as_ref() }.unwrap();
                let netmask = unsafe { (c.netmask as *const SockAddrInet4).as_ref() }.unwrap();
                // TODO: I'm not sure what addr.port does, might be useful
                Address::Ipv4 {
                    addr: addr.addr.into(),
                    netmask: netmask.addr.into(),
                }
            }
            AF_INET6 => {
                let addr = unsafe { (c.addr as *const SockAddrInet6).as_ref() }.unwrap();
                // TODO: I'm not sure what addr.port does, might be useful
                Address::Ipv6 {
                    addr: addr.addr.into(),
                }
            }
            AF_PACKET => {
                let addr = unsafe { (c.addr as *const SockAddrLL).as_ref() }.unwrap();
                // Address::Ipv6(addr.addr.into())
                assert_eq!(
                    addr.halen, 6,
                    "Currently only supports/expects mac addresses"
                );
                Address::Mac {
                    addr: MacAddr(addr.addr[..6].try_into().unwrap()),
                }
            }
            x => {
                println!("Unknown address: {x}");
                continue;
            }
        };
        out.push(IfAddr { name, addr });
    }

    out
}

// Wrapper around the data we get, to ensure it is always freed.
#[derive(Debug)]
struct IfAddrsList {
    if_addr: *mut IfAddrs,
}

impl IfAddrsList {
    fn get() -> Self {
        let mut if_addr = null_mut();
        let errcode = unsafe { getifaddrs(&mut if_addr) };
        if errcode != 0 {
            todo!("Could not get interfaces: {errcode}");
        }
        IfAddrsList { if_addr }
    }
}

impl Drop for IfAddrsList {
    fn drop(&mut self) {
        unsafe { freeifaddrs(self.if_addr) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfAddr {
    #[allow(dead_code)]
    pub name: String,
    pub addr: Address,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Address {
    Ipv4 {
        addr: std::net::Ipv4Addr,
        netmask: std::net::Ipv4Addr,
    },
    Ipv6 {
        addr: std::net::Ipv6Addr,
    },
    Mac {
        addr: MacAddr,
    },
}
