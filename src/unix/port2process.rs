use std::{collections::HashMap, ffi::OsString, fs::ReadDir, io, path::PathBuf, str::FromStr};

use nom::{
    bytes::complete::{tag, take_until},
    character::complete::{digit1, space1},
    IResult,
};

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub enum Port {
    TCP(u16),
    TCP6(u16),
    UDP(u16),
    // UDP6(u16),
}

#[derive(Debug, Clone)]
pub struct Process {
    #[allow(unused)] // We likely want to display this in the future
    pub pid: usize,
    #[allow(unused)] // We likely want to display this in the future
    pub fd: usize,
    pub name: String,
}

// We cannot (easily) use `?` for `Option<Result<T>>`, this macro returns in
// case of Èrr`.
macro_rules! forward_err {
    // Can be used to return early.
    ($res:expr, return) => {
        match $res {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        }
    };
    // Can be used to ignore errors and skip the problematic entry.
    ($res:expr, continue) => {
        match $res {
            Ok(v) => v,
            Err(_) => {
                continue;
            }
        }
    };
}
macro_rules! forward_opt {
    ($opt:expr, continue) => {
        match $opt {
            Some(v) => v,
            None => continue,
        }
    };
}

struct ProcessIter(ReadDir);

impl ProcessIter {
    fn new() -> io::Result<Self> {
        let proc_dir = match std::fs::read_dir("/proc/") {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(Self(proc_dir))
    }
}

impl Iterator for ProcessIter {
    type Item = io::Result<PidEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        for entry in &mut self.0 {
            let entry = forward_err!(entry, continue);
            let pid = forward_opt!(parse(entry.file_name()), continue);
            let sockets = forward_err!(SocketFdIter::new(entry.path()), continue);
            return Some(Ok(PidEntry { pid, sockets }));
        }
        return None;
    }
}

#[derive(Debug)]
struct PidEntry {
    pid: usize,
    sockets: SocketFdIter,
}

#[derive(Debug)]
struct SocketFdIter(ReadDir);

impl SocketFdIter {
    fn new(path: PathBuf) -> io::Result<Self> {
        let fd_dir = match std::fs::read_dir(path.join("fd")) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(Self(fd_dir))
    }
}

impl Iterator for SocketFdIter {
    type Item = io::Result<SocketEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        for entry in &mut self.0 {
            let entry = forward_err!(entry, continue);
            let fd: usize = forward_opt!(parse(entry.file_name()), continue);
            let path = forward_err!(std::fs::read_link(entry.path()), continue);
            let ino: usize = forward_opt!(
                path.to_str()
                    .and_then(|p| p.strip_prefix("socket:["))
                    .and_then(|p| p.strip_suffix(']'))
                    .and_then(|p| p.parse().ok()),
                continue
            );
            return Some(Ok(SocketEntry { fd, ino }));
        }
        return None;
    }
}

#[derive(Debug)]
struct SocketEntry {
    fd: usize,
    ino: usize,
}

/// Helper function that makes it easier to convert an OS string to a number.
fn parse<O: FromStr>(s: OsString) -> Option<O> {
    s.to_str().and_then(|v| v.parse().ok())
}

fn delimited_procname(i: &str) -> IResult<&str, &str> {
    nom::sequence::delimited(tag("("), take_until(")"), tag(")"))(i)
}
fn procstat2filename(i: &str) -> IResult<&str, &str> {
    nom::sequence::preceded(nom::sequence::tuple((digit1, space1)), delimited_procname)(i)
}

fn read_process_name(pid: usize) -> io::Result<String> {
    let i = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    Ok(procstat2filename(&i)
        .expect(&format!("'/proc/{pid}/stat' to be well formed"))
        .1
        .to_owned())
}

fn proc_net(i: &str) -> (u16, usize) {
    let fields: Vec<&str> = i.split_ascii_whitespace().collect();
    assert!(fields.len() >= 10, "'/proc/net/tcp' to be well formed");

    let (_localip, localport) = fields[1].split_once(':').unwrap();
    let localport = u16::from_str_radix(localport, 16).unwrap();
    let ino: usize = fields[9].parse().unwrap();

    (localport, ino)
}

fn read_inode2port_mapping() -> io::Result<HashMap<usize, Port>> {
    let mut map = HashMap::new();

    // TCP
    let i = std::fs::read_to_string(format!("/proc/net/tcp"))?;
    for line in i.lines().skip(1) {
        let (port, ino) = proc_net(line);
        map.insert(ino, Port::TCP(port));
    }

    // TCP (over IPv6)
    let i = std::fs::read_to_string(format!("/proc/net/tcp6"))?;
    for line in i.lines().skip(1) {
        let (port, ino) = proc_net(line);
        map.insert(ino, Port::TCP6(port));
    }

    // UDP
    let i = std::fs::read_to_string(format!("/proc/net/udp"))?;
    for line in i.lines().skip(1) {
        let (port, ino) = proc_net(line);
        map.insert(ino, Port::UDP(port));
    }

    Ok(map)
}

pub struct PortProcessIter {
    inode2port: HashMap<usize, Port>,
    processes: ProcessIter,
    process: Option<PidEntry>,
    process_name: Option<String>,
}

impl PortProcessIter {
    fn new() -> io::Result<Self> {
        let inode2port = read_inode2port_mapping()?;
        Ok(Self {
            inode2port,
            processes: ProcessIter::new()?,
            process: None,
            process_name: None,
        })
    }
}

impl Iterator for PortProcessIter {
    type Item = io::Result<(Port, Process)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // Go to the next process if we're done
            if let None = self.process {
                match self.processes.next() {
                    Some(Ok(e)) => self.process = Some(e),
                    Some(Err(e)) => return Some(Err(e)),
                    None => return None,
                }
            }
            // If we don't have a next process we're done (should be unreachable)
            let e = self.process.as_mut()?;
            // Iterate through the file descriptors, looking for sockets.
            let se = match e.sockets.next() {
                Some(v) => forward_err!(v, continue),
                None => {
                    self.process = None;
                    self.process_name = None;
                    continue;
                }
            };
            // We found one, lazily fetch the name
            let name = match &self.process_name {
                Some(name) => name.clone(),
                None => {
                    let name = forward_err!(read_process_name(e.pid), continue);
                    self.process_name = Some(name.clone());
                    name
                }
            };
            // Lookup the port using the inode and yield.
            let port = *forward_opt!(self.inode2port.get(&se.ino), continue);
            let process = Process {
                pid: e.pid,
                fd: se.fd,
                name: name.clone(),
            };
            return Some(Ok((port, process)));
        }
    }
}

pub fn read_port2process() -> io::Result<PortProcessIter> {
    PortProcessIter::new()
}
