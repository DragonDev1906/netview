use std::fmt::{Display, Write};
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

use config::Config;
use fmt_with_ctx::CDisplay;
use fmt_with_ctx::CWith;
use hex::ToHex;
use libc::c::signal;
use libc::ioctl::get_terminal_size;
use protocols::ipv4::ReconstructedPayload;
use protocols::tcp::TcpReconstructor;
use protocols::Ethertype;
use protocols::IpProtocol;
use state::{LinkKey, State};

mod libc {
    //! Functions to interface with the OS using libc.

    // Functions from the C stdlib and relevant types/constants.
    pub mod c;
    // Safe wrapper around anything related to interfaces.
    pub mod iface;
    // Safe wrapper around raw sockets.
    pub mod raw_socket;
    // Things related to ioctl (currently just for tui)
    pub mod ioctl;
}
mod config;
mod fmt_with_ctx;
mod ifaware;
mod protocols;
mod state;
mod unix {
    //! Functions to interface with the OS using /proc (and others not going
    //! through libc).
    pub mod port2process;
}
mod tui;

use libc::iface::interface_addresses;
use libc::raw_socket::RawSocket;
use tui::{Area, Line};

// About promisceus mode (C): https://stackoverflow.com/questions/114804/reading-from-a-promiscuous-network-device

struct ProtoPrinter<'a> {
    pub buf: String,
    config: &'a Config,
}

impl<'a> ProtoPrinter<'a> {
    fn new(config: &'a Config) -> Self {
        Self {
            buf: String::new(),
            config,
        }
    }
    // TODO: Cache this
    fn iface(&mut self, ifindex: u32) -> &mut Self {
        // TODO: We probably don't want to do this for every single package.
        let ifname = libc::iface::index2name(ifindex).unwrap_or_else(|| ifindex.to_string());
        write!(
            self.buf,
            "{}{ifname}{}\t",
            self.config.color.iface(),
            self.config.color.reset()
        )
        .expect("Write to string to not fail");
        self
    }
    fn prefix(&self) -> &'static str {
        if self.buf.is_empty() {
            ""
        } else {
            " "
        }
    }
    fn add<T>(&mut self, p: T) -> &mut Self
    where
        for<'c> T: CDisplay<&'c Config>,
    {
        let prefix = self.prefix();
        write!(self.buf, "{prefix}{}", p.with(self.config)).expect("Write to string to not fail");
        self
    }
    fn add_named<N, T>(&mut self, name: N, p: T) -> &mut Self
    where
        N: Display,
        for<'c> T: CDisplay<&'c Config>,
    {
        let prefix = self.prefix();
        write!(
            self.buf,
            "{prefix}{}{name}{} {}",
            self.config.color.protocol(),
            self.config.color.reset(),
            p.with(self.config)
        )
        .expect("Write to string to not fail");
        self
    }
    fn add_named_data<N: Display>(&mut self, name: N, data: &[u8]) -> &mut Self {
        let prefix = self.prefix();
        write!(
            self.buf,
            "{prefix}{}{name} {}{}{}",
            self.config.color.protocol(),
            self.config.color.hex(),
            data.encode_hex::<String>(),
            self.config.color.reset(),
        )
        .expect("Write to string to not fail");
        self
    }
    fn add_data(&mut self, data: &[u8]) -> &mut Self {
        let prefix = self.prefix();
        write!(
            self.buf,
            "{prefix}{}{}{}",
            self.config.color.hex(),
            data.encode_hex::<String>(),
            self.config.color.reset(),
        )
        .expect("Write to string to not fail");
        self
    }
    fn print(&self) {
        println!("{}", self.buf)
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

const SIGWINCH: i32 = 28;
static WINDOW_RESIZED: AtomicBool = AtomicBool::new(false);

/// Signal handler
extern "C" fn signal_handler(signo: i32) {
    match signo {
        SIGWINCH => WINDOW_RESIZED.store(true, Ordering::Relaxed),
        _ => {}
    }
}

fn register_signal_handlers() {
    // TODO: This should perhaps be changed to sigaction.
    // See https://www.man7.org/linux/man-pages/man2/signal.2.html
    unsafe { signal(SIGWINCH, signal_handler) };
}

fn fullscreen_box() -> tui::Box<'static> {
    let term_size = get_terminal_size().unwrap();
    let area: Area = term_size.into();
    tui::Box {
        area,
        border_color: "\x1b[34m",
    }
}

fn setup_tui_packets() -> (tui::Box<'static>, tui::Container) {
    let b = fullscreen_box();
    (b, tui::Container::new(b.inner()))
}

fn main() {
    register_signal_handlers();

    // for i in 2..=12 {
    //     println!("{}", truncate_visible("123456789abdef", i, 1));
    //     println!("{}", truncate_visible("\tx", i, 1));
    // }
    // return;

    let (box_, mut container) = setup_tui_packets();
    // container.append_line(Line {
    //     data: "123456789abcdef".to_owned(),
    //     highlight: false,
    // });
    // container.append_line(Line {
    //     data: "fin".to_owned(),
    //     highlight: false,
    // });

    tui::clear_keep_scrollback();
    box_.draw(Some("\x1b[1mPackets"), false);
    container.draw(None);
    std::io::stdout().flush().unwrap();

    run(box_, &mut container);

    // c.append_line(Line {
    //     data: "Hello".to_owned(),
    //     highlight: false,
    // });
    // c.append_line(Line {
    //     data: "World".to_owned(),
    //     highlight: false,
    // });
    // c.draw(None);

    // std::io::stdout().flush().unwrap();
    // std::thread::sleep(Duration::from_secs(1));
    // c.append_missing(|line_num| {
    //     if line_num <= 20 {
    //         Some(Line {
    //             data: format!("Line {line_num}"),
    //             highlight: false,
    //         })
    //     } else {
    //         None
    //     }
    // });
    // c.draw(Some(8));
    // std::io::stdout().flush().unwrap();

    // Avoid a bunch of warnings for unused code while testing the tui.
    // if false {
    //     main2();
    // }

    // dbg!(area);
    // loop {}

    // tui::clear();
    // std::io::stdout().flush().unwrap();
    // let mut area = Area {
    //     x: 1,
    //     y: 1,
    //     w: 20,
    //     h: 20,
    // };
    // let mut i = 31;
    // while !area.empty() {
    //     let b = tui::Box {
    //         area,
    //         border_color: &format!("\x1b[{i}m"),
    //     };
    //     b.draw(Some("\x1b[0mHello"), true);
    //     area = b.inner();
    //     i += 1;
    // }
    // print!("\x1b[0m");
}

// TODO: We should probable restructure this (allowing packet processing in the
// background).
fn run(mut box_: tui::Box<'_>, container: &mut tui::Container) {
    // UI configuration
    let config = Config::default();

    // State + data storage
    let mut state = State::default();
    let mut ipv4_reconstructor = crate::protocols::ipv4::IPv4Reconstructor::default();
    let mut tcp_reconstructor = crate::protocols::tcp::TcpReconstructor::default();

    // Fetch information about the interfaces
    let addrs = interface_addresses();
    // dbg!(&addrs);
    state.overwrite_iface_addrs(addrs);

    // Start listening for packets
    let mut s = RawSocket::open().unwrap();
    // dbg!(&s);

    // Read the current port:process mappings just after we opened the socket.
    state.update_port2process();

    loop {
        let pkt = s.recv().unwrap();
        let (payload, eth) = protocols::ethernet(&pkt.data).unwrap();

        let mut pp = ProtoPrinter::new(&config);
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
                    ReconstructedPayload::NotFragmented(payload) => handle_ip(
                        &mut pp,
                        &mut state,
                        &mut tcp_reconstructor,
                        link,
                        ipv4.protocol,
                        payload,
                    ),
                    ReconstructedPayload::Finished(payload) => handle_ip(
                        &mut pp,
                        &mut state,
                        &mut tcp_reconstructor,
                        link,
                        ipv4.protocol,
                        &payload,
                    ),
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
                    None | Some(_) => handle_ip(
                        &mut pp,
                        &mut state,
                        &mut tcp_reconstructor,
                        link,
                        ipv6.next_header,
                        payload,
                    ),
                }
            }
            Ethertype::EtherType(_) => {
                pp.add_named_data(eth.ethertype, payload);
            }
            Ethertype::LLC => {
                pp.add_named_data("LLC", payload);
            }
        }

        // TODO: For now we only update the UI when receiving a packet, ideally
        // we'd do that while waiting for new packets (more responsive tui), but
        // at the moment we're running a single thread and use blocking IO.
        if WINDOW_RESIZED.swap(false, Ordering::Relaxed) {
            box_ = fullscreen_box(); // TODO: Add resize function to the box?
            container.resize(box_.inner());
        }

        // pp.print();
        container.append_line(Line {
            data: pp.buf,
            highlight: false,
        });
        container.show_last_line();

        // This avoids havng to output spaces for every single character (tabs
        // don't overwrite what was previously there).
        tui::clear_no_scrollback();
        box_.draw(Some("\x1b[1mPackets"), false);
        container.draw(None);
        std::io::stdout().flush().unwrap();
        // println!("{state}");
    }
}

// Expects reconstruted payload
fn handle_ip(
    pp: &mut ProtoPrinter,
    state: &mut State,
    tcp_reconstructor: &mut TcpReconstructor,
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

            // TODO: Reconstruct TCP (otherwise we'll have problems parsing
            // anything on it that is longer than one frame).

            // TODO: Properly handle the direction (which is relevant for tcp),
            // at the moment this can only handle client->server messages
            match (tcp.dst_port, tcp.src_port) {
                (443 | 1337, _) | (_, 443 | 1337) => {
                    if let Some(data) = tcp_reconstructor.reconstruct(link, &tcp, payload) {
                        // Try parsing TLS, then commit to the data we've
                        // read/parsed.
                        match protocols::tls13(data.as_ref()) {
                            Ok((unread, tls13)) => {
                                dbg!(&tls13);
                                let count = data.as_ref().len() - unread.len();
                                dbg!(count, unread.len());
                                pp.add_named("TLS", tls13);
                                if unread.len() > 0 {
                                    pp.add_named_data("partial", unread);
                                }
                                data.acknowledge(count);
                            }
                            // On error: Drop the reconstructed data, thus marking all as unread.
                            Err(e) => {
                                write!(std::io::stderr(), "TLS error: {e}\n").unwrap();
                                dbg!(tcp, data);
                            }
                        }
                    }
                }
                _ => {
                    pp.add_data(payload);
                }
            }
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
    pp.add_named(protocol, ifaware::udp(&udp, &state.port2process));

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
