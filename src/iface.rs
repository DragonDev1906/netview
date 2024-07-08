const IF_NAMESIZE: usize = 16; // From the C header

extern "C" {
    fn if_indextoname(ifindex: u32, ifname: *mut u8) -> *const u8;
}

pub fn index2name(ifindex: u32) -> Option<String> {
    let mut buf = vec![0; IF_NAMESIZE];
    let ret = unsafe { if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ret.is_null() {
        None
    } else {
        Some(String::from_utf8(buf).expect("iface name to be valid UTF-8"))
    }
}
