use std::{
    fmt::Display,
    net::{Ipv4Addr, Ipv6Addr},
};

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u32, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::{
    config::Config,
    fmt_with_ctx::{CDisplay, CWith},
};

#[derive(Debug)]
pub struct DNS<'a> {
    pub id: u16,
    pub response: bool,
    pub opcode: Opcode,
    pub authorative_answer: bool,
    pub truncated: bool,
    pub recursion_denied: bool,
    pub recursion_available: bool,
    pub response_code: ResponseCode,

    pub questions: Vec<Query>,
    pub answers: Vec<Record<'a>>,
    pub name_servers: Vec<Record<'a>>,
    pub additional: Vec<Record<'a>>,
}

impl CDisplay<&Config> for DNS<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.id, self.opcode)?;
        if self.response {
            write!(f, " Response({})", self.response_code)?;
        }
        if self.authorative_answer {
            f.write_str(" Auth")?;
        }
        if self.truncated {
            f.write_str(" Trunc")?;
        }
        if self.recursion_denied {
            f.write_str(" RD")?;
        }
        if self.recursion_available {
            f.write_str(" RA")?;
        }
        for q in &self.questions {
            write!(f, " Q({q})")?;
        }
        for a in &self.answers {
            write!(f, " A({})", a.with(c))?;
        }
        for n in &self.name_servers {
            write!(f, " NS({})", n.with(c))?;
        }
        for a in &self.additional {
            write!(f, " AD({})", a.with(c))?;
        }

        Ok(())
    }
}

#[derive(Debug)]
pub struct Opcode(pub u8);

impl Display for Opcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => f.write_str("QUERY"),
            1 => f.write_str("IQUERY"),
            2 => f.write_str("STATUS"),
            x => write!(f, "Reserved({x})"),
        }
    }
}

#[derive(Debug)]
pub struct ResponseCode(pub u8);

impl Display for ResponseCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => f.write_str("Ok"),
            1 => f.write_str("Format Error"),
            2 => f.write_str("Server Failure"),
            3 => f.write_str("Name Error"),
            4 => f.write_str("Not Implemented"),
            5 => f.write_str("Refused"),
            x => write!(f, "Reserved({x})"),
        }
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Copy, Clone)]
pub struct Type(pub u16);

// See https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4
impl Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self.0 {
            1 => "A",      // Host address
            2 => "NS",     // Authorative Nameserver
            3 => "MD",     // Mail destination (obsolete, use MX)
            4 => "MF",     // Mail forwarder (obsolete, use MX)
            5 => "CNAME",  // canonical name for an alias
            6 => "SOA",    // marks the start of a zone of authority
            7 => "MB",     // mailbox domain name (EXPERIMENTAL)
            8 => "MG",     // mail group member (EXPERIMENTAL)
            9 => "MR",     // mail rename domain name (EXPERIMENTAL)
            10 => "NULL",  // null RR (EXPERIMENTAL)
            11 => "WKS",   // well known service description
            12 => "PTR",   // domain name pointer
            13 => "HINFO", // host information
            14 => "MINFO", // mailbox or mail list information
            15 => "MX",    // mail exchange
            16 => "TXT",   // text strings
            // Defined in later RFCs
            24 => "SIG",
            25 => "KEY",
            28 => "AAAA", // IPv6
            41 => "OPT",  // See https://www.rfc-editor.org/rfc/rfc6891.html#section-6
            // QTypes
            252 => "AXFR",  // A request for a transfer of an entire zone
            253 => "MAILB", // A request for mailbox-related records (MB, MG or MR)
            254 => "MAILA", // A request for mail agent RRs (Obsolete - see MX)
            255 => "*",     // A request for all records

            x => return write!(f, "{x}"),
        };
        f.write_str(s)
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Copy, Clone)]
pub struct Class(pub u16);

impl Display for Class {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self.0 {
            1 => "IN", // the Internet
            2 => "CS", // he CSNET class (Obsolete - used only for examples in some obsolete RFCs)
            3 => "CH", // the CHAOS class
            4 => "HS", // Hesiod
            // QClass
            255 => "*", // any class

            x => return write!(f, "{x}"),
        };
        f.write_str(s)
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
pub struct Query {
    name: String,
    ty: Type,
    class: Class,
}

impl Display for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Append a "." to indicate the root
        write!(f, "{}. {} {}", self.name, self.class, self.ty)
    }
}

#[derive(Debug)]
pub struct Record<'a> {
    pub name: String,
    pub ty: Type,
    pub class: Class,
    pub ttl: u32,
    pub data: &'a [u8],
    pub full_data: &'a [u8], // Currently needed by display, which contains some of the decoding.
}

// TODO: Use Config
impl CDisplay<&Config> for Record<'_> {
    fn cfmt(&self, _c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // TODO: This decoding should probably happen together with all other
        // decoding and not here.
        match self.ty.0 {
            1 => {
                // A
                // TODO: Don't panic if the data has the wrong size
                let addr: [u8; 4] = self.data.try_into().unwrap();
                let addr: Ipv4Addr = addr.into();
                write!(
                    f,
                    "{}. {} {} ttl={} data={addr}",
                    self.name, self.class, self.ty, self.ttl,
                )
            }
            5 => {
                // CNAME
                let (_, cname) = labels(self.full_data)(self.data).unwrap();
                write!(
                    f,
                    "{}. {} {} ttl={} data={cname}",
                    self.name, self.class, self.ty, self.ttl,
                )
            }
            28 => {
                // AAAA
                // TODO: Don't panic if the data has the wrong size
                let addr: [u8; 16] = self.data.try_into().unwrap();
                let addr: Ipv6Addr = addr.into();
                write!(
                    f,
                    "{}. {} {} ttl={} data={addr}",
                    self.name, self.class, self.ty, self.ttl,
                )
            }
            41 => {
                // OPT
                // A more useful representation for the (by now) cmmon OPT record.
                let rcode = (self.ttl >> 24) & 0xff;
                let version = (self.ttl >> 16) & 0xff;
                let dnssec_ok = (self.ttl) & 0x00008000 > 0;
                write!(
                    f,
                    "{} udp={}, rcode={rcode}, version={version}",
                    self.ty, self.class,
                )?;
                if dnssec_ok {
                    write!(f, ", dnssec")?;
                }
                // Data contains key value pairs, we use nom to decode those. We
                // might want to move this to the decoding part instead of
                // having it here in Display.
                for (code, value) in rr_opt_rdata(self.data).unwrap().1 {
                    write!(f, ", {code}={}", value.encode_hex::<String>())?;
                }
                Ok(())
            }
            _ => {
                // Append a "." to the name to indicate the root
                write!(
                    f,
                    "{}. {} {} ttl={} data={}",
                    self.name,
                    self.class,
                    self.ty,
                    self.ttl,
                    self.data.encode_hex::<String>(),
                )
            }
        }
    }
}

#[derive(Debug)]
pub struct Edns0OptionCode(pub u16);

impl Display for Edns0OptionCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self.0 {
            1 => "LLQ",
            2 => "UpdateLease",
            3 => "NSID",

            5 => "DAU",
            6 => "DHA",
            7 => "N3U",
            8 => "EdnsClientSubnet",
            9 => "EdnsExpire",
            10 => "COOKIE",
            11 => "EdnsTcpKeepalive",
            12 => "Padding",
            13 => "CHAIN",
            14 => "EdnsKeyTag",
            15 => "ExtendedDnsError",
            16 => "EdnsClientTag",
            17 => "EdnsServerTag",
            18 => "ReportChannl",
            x => return write!(f, "{x}"),
        };
        f.write_str(s)
    }
}

fn rr_opt_rdata_entry(i: &[u8]) -> IResult<&[u8], (Edns0OptionCode, &[u8])> {
    let (i, (code, len)) = (be_u16, be_u16).parse(i)?;
    let (i, value) = take(len as usize)(i)?;
    Ok((i, (Edns0OptionCode(code), value)))
}

fn rr_opt_rdata(i: &[u8]) -> IResult<&[u8], Vec<(Edns0OptionCode, &[u8])>> {
    nom::multi::many0(rr_opt_rdata_entry)(i)
}

// > The labels must follow the rules for ARPANET host names.  They must start
// > with a letter, end with a letter or digit, and have as interior characters
// > only letters, digits, and hyphen.  There are also some restrictions on the
// > length.  Labels must be 63 characters or less.
//
// Note: This returns all labels concatinated with a `.` instead of a Vec of
// individual labels.
//
// Note: full_data doesn't really have to have the sam elifetime as input (it
// could live only as long as this function lives). But I couldn't get the
// lifetimes to work that way so they now are the same. As far as I can tell the
// returned reference always points to input.
fn labels<'a>(full_data: &'a [u8]) -> impl Fn(&'a [u8]) -> IResult<&'a [u8], String> {
    |input| {
        // Slice pointing to where the next labels are.
        let mut data: &[u8] = input;
        let mut remaining: &'a [u8] = input;
        let mut in_pointer = false;
        let mut out = String::new();
        loop {
            let (o, length) = be_u8(data)?;
            // Update the remaining data pointer
            if !in_pointer {
                remaining = &remaining[1..];
            }
            // Check if we are done
            if length == 0 {
                return Ok((remaining, out));
            }
            // Update the data pointer and check if it is a pointer.
            if length & 0xc0 == 0xc0 {
                // Pointer into the entire dns structure: It consists of 2 bytes
                let (_, offset_low) = be_u8(o)?;
                let offset = (((length & 0x3f) as usize) << 8) + offset_low as usize;
                if offset >= full_data.len() {
                    return Err(nom::Err::Error(nom::error::Error {
                        input: &data[..2],
                        code: nom::error::ErrorKind::Fail,
                    }));
                }
                data = &full_data[offset..];
                if !in_pointer {
                    remaining = &remaining[1..];
                }
                in_pointer = true;
                // Pointer points to a length (or pointer) field, so we have to
                // read that one first before we can continue with readig the
                // label.
                continue;
            } else {
                data = o;
            }
            let (o, label) = take(length as usize)(data)?;
            // Append to the output
            let label = String::from_utf8(label.to_vec()).map_err(|_| {
                nom::Err::Error(nom::error::Error {
                    input: data,
                    code: nom::error::ErrorKind::Fail,
                })
            })?;
            if out.len() > 0 {
                out.push('.');
                out.push_str(&label);
            } else {
                out.push_str(&label);
            }
            // Update our pointers
            data = o;
            if !in_pointer {
                remaining = &remaining[(length as usize)..];
            }
        }
    }
}

fn query<'a>(full_data: &'a [u8]) -> impl Fn(&'a [u8]) -> IResult<&'a [u8], Query> {
    |i| {
        let (i, name) = labels(full_data)(i)?;
        let (i, (ty, class)) = (be_u16, be_u16).parse(i)?;
        Ok((
            i,
            Query {
                name,
                ty: Type(ty),
                class: Class(class),
            },
        ))
    }
}

fn record<'a>(full_data: &'a [u8]) -> impl Fn(&'a [u8]) -> IResult<&'a [u8], Record<'a>> {
    |i| {
        let (i, name) = labels(full_data)(i)?;
        let (i, (ty, class)) = (be_u16, be_u16).parse(i)?;
        let (i, (ttl, length)) = (be_u32, be_u16).parse(i)?;
        let (i, data) = take(length as usize)(i)?;

        Ok((
            i,
            Record {
                name,
                ty: Type(ty),
                class: Class(class),
                ttl,
                data,
                full_data,
            },
        ))
    }
}

// See https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1
pub fn dns(i: &[u8]) -> IResult<&[u8], DNS> {
    let full_data = i;

    // Header
    let (i, id) = be_u16(i)?;
    let (i, (a, b)) = (be_u8, be_u8).parse(i)?;

    let response = a & 0x80 > 0;
    let opcode = Opcode((a >> 3) & 0x04);
    let authorative_answer = a & 0x04 > 0;
    let truncated = a & 0x02 > 0;
    let recursion_denied = a & 0x01 > 0;

    let recursion_available = b & 0x80 > 0;
    let _reserved = (b & 0x70) >> 4;
    let response_code = ResponseCode(b & 0x04);

    let (i, (qdcount, ancount)) = (be_u16, be_u16).parse(i)?;
    let (i, (nscount, adcount)) = (be_u16, be_u16).parse(i)?;

    // Body
    let (i, questions) = nom::multi::count(query(full_data), qdcount.into())(i)?;
    let (i, answers) = nom::multi::count(record(full_data), ancount.into())(i)?;
    let (i, name_servers) = nom::multi::count(record(full_data), nscount.into())(i)?;
    let (i, additional) = nom::multi::count(record(full_data), adcount.into())(i)?;

    Ok((
        i,
        DNS {
            id,
            response,
            opcode,
            authorative_answer,
            truncated,
            recursion_denied,
            recursion_available,
            response_code,
            questions,
            answers,
            name_servers,
            additional,
        },
    ))
}
