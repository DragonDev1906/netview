use std::fmt::Write;

use hex::ToHex;

pub use parse::tls13;

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::CDisplay,
};

#[derive(Debug)]
pub struct Tls13<'a> {
    records: Vec<Record<'a>>,
}

#[derive(Debug)]
pub enum Record<'a> {
    Handshake(HandshakeMsg<'a>),
    ChangeCipherSpec,
    EncryptedExtensions { max_len: u16 },
    NotImplemented(u8),
}

#[derive(Debug)]
pub enum HandshakeMsg<'a> {
    ClientHello(ClientHello<'a>),
    ServerHello(ServerHello<'a>),
    NotImplemented(u8),
}

#[derive(Debug)]
pub struct ClientHello<'a> {
    pub legacy_session_id: SessionID<'a>,
    pub cipher_suites: Vec<CipherSuite>,
    pub compression_methods: Vec<CompressionMethod>,
    pub extensions: Vec<Extension<'a>>,
}

#[derive(Debug)]
pub struct ServerHello<'a> {
    pub legacy_session_id: SessionID<'a>,
    pub cipher_suite: CipherSuite,
    pub compression_method: CompressionMethod,
    pub extensions: Vec<Extension<'a>>,
}

pub struct SessionID<'a>(&'a [u8]);

impl<'a> std::fmt::Debug for SessionID<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.encode_hex::<String>())
    }
}

#[derive(Copy, Clone)]
pub struct CipherSuite(u16);

impl std::fmt::Debug for CipherSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self.0 {
            0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
            0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
            0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
            0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
            0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
            0x006b => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
            0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
            0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
            0x009e => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            0x009f => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            0x00ff => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
            0x1301 => "TLS_AES_128_GCM_SHA256",
            0x1302 => "TLS_AES_256_GCM_SHA384",
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
            0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            0xccaa => "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            x => return f.debug_tuple("CipherSuite").field(&x).finish(),
        };
        f.write_str(s)
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct CompressionMethod(u8);

impl std::fmt::Debug for CompressionMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self.0 {
            0x00 => "null",
            x => return f.debug_tuple("CompressionMethod").field(&x).finish(),
        };
        f.write_str(s)
    }
}

pub enum Extension<'a> {
    /// Unless I'm mistaken this will always be of length 1 (unless for
    /// malicious traffic), as there must not be duplicate types and the rfc
    /// only defines one type.
    ServerName {
        // As of now TLS only allows one entry per type and only has the
        // hostname type.
        hostname: &'a [u8],
    },
    // MaxFragmentLength,
    // StatusRequest,
    // SupportedGroups,
    // SignatureAlgorithms,
    // UseSRTP,
    // Heartbeat,
    // ApplicationLayerProtocolNegotiation,
    // SignedCertificateTimestamp,
    // ClientCertificateType,
    // ServerCertificateType,
    // Padding,
    // PreSharedKey,
    // EarlyData,
    // SupportedVersions,
    // Cookie,
    // PskKeyExchangeModes,
    // CertificateAuthorities,
    // OidFilters,
    // PostHandshakeAuth,
    // SignatureAlgorithmsCert,
    // KeyShare,
    Unknown(u16, &'a [u8]),
}

impl<'a> std::fmt::Debug for Extension<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServerName { hostname } => f
                .debug_struct("ServerName")
                .field("hostname", &String::from_utf8_lossy(hostname))
                .finish(),
            // Self::MaxFragmentLength => write!(f, "MaxFragmentLength"),
            // Self::StatusRequest => write!(f, "StatusRequest"),
            // Self::SupportedGroups => write!(f, "SupportedGroups"),
            // Self::SignatureAlgorithms => write!(f, "SignatureAlgorithms"),
            // Self::UseSRTP => write!(f, "UseSRTP"),
            // Self::Heartbeat => write!(f, "Heartbeat"),
            // Self::ApplicationLayerProtocolNegotiation => {
            //     write!(f, "ApplicationLayerProtocolNegotiation")
            // }
            // Self::SignedCertificateTimestamp => write!(f, "SignedCertificateTimestamp"),
            // Self::ClientCertificateType => write!(f, "ClientCertificateType"),
            // Self::ServerCertificateType => write!(f, "ServerCertificateType"),
            // Self::Padding => write!(f, "Padding"),
            // Self::PreSharedKey => write!(f, "PreSharedKey"),
            // Self::EarlyData => write!(f, "EarlyData"),
            // Self::SupportedVersions => write!(f, "SupportedVersions"),
            // Self::Cookie => write!(f, "Cookie"),
            // Self::PskKeyExchangeModes => write!(f, "PskKeyExchangeModes"),
            // Self::CertificateAuthorities => write!(f, "CertificateAuthorities"),
            // Self::OidFilters => write!(f, "OidFilters"),
            // Self::PostHandshakeAuth => write!(f, "PostHandshakeAuth"),
            // Self::SignatureAlgorithmsCert => write!(f, "SignatureAlgorithmsCert"),
            // Self::KeyShare => write!(f, "KeyShare"),
            Self::Unknown(arg0, arg1) => f
                .debug_tuple("Unknown")
                .field(arg0)
                .field(&arg1.encode_hex::<String>())
                .finish(),
        }
    }
}

impl CDisplay<&Config> for Tls13<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for record in &self.records {
            match record {
                Record::Handshake(HandshakeMsg::ClientHello(ch)) => {
                    write!(
                        f,
                        "{}ClientHello{} ",
                        c.color.sub_protocol(),
                        c.color.reset()
                    )?;
                    if c.vis.tls >= DetailLevel::Details {
                        ch.cfmt(c, f)?;
                    }
                }
                Record::Handshake(HandshakeMsg::ServerHello(sh)) => {
                    write!(
                        f,
                        "{}ServerHello{} ",
                        c.color.sub_protocol(),
                        c.color.reset()
                    )?;
                    if c.vis.tls >= DetailLevel::Details {
                        sh.cfmt(c, f)?;
                    }
                }
                Record::Handshake(HandshakeMsg::NotImplemented(x)) => write!(
                    f,
                    "{}Handshake{}({x}){} ",
                    c.color.sub_protocol(),
                    c.color.less_important(),
                    c.color.reset()
                )?,
                Record::ChangeCipherSpec => {
                    write!(f, "{}ChangeCipherSpec ", c.color.sub_protocol())?
                }
                Record::EncryptedExtensions { max_len } => write!(
                    f,
                    "{}EncryptedExtensions{} max={max_len}",
                    c.color.sub_protocol(),
                    c.color.reset()
                )?,
                Record::NotImplemented(x) => write!(
                    f,
                    "{}Record{}({x}){} ",
                    c.color.sub_protocol(),
                    c.color.less_important(),
                    c.color.reset()
                )?,
            }
        }
        Ok(())
    }
}
impl CDisplay<&Config> for ClientHello<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}ciphers={} ",
            c.color.common_options(),
            self.cipher_suites.len()
        )?;
        if self.compression_methods != [CompressionMethod(0)] {
            write!(
                f,
                "{}compression={:?} ",
                c.color.rare_option(),
                self.compression_methods
            )?;
        }
        if c.vis.tls < DetailLevel::Complete {
            write!(
                f,
                "{}extensions={} ",
                c.color.common_options(),
                self.extensions.len()
            )
        } else {
            for ext in &self.extensions {
                ext.cfmt(c, f)?;
                f.write_char(' ')?;
            }
            Ok(())
        }
    }
}
impl CDisplay<&Config> for ServerHello<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{:?} ", c.color.reset(), self.cipher_suite)?;
        if self.compression_method != CompressionMethod(0) {
            write!(
                f,
                "{}compression={:?} ",
                c.color.rare_option(),
                self.compression_method
            )?;
        }
        if c.vis.tls < DetailLevel::Complete {
            write!(
                f,
                "{}extensions={} ",
                c.color.common_options(),
                self.extensions.len()
            )
        } else {
            for ext in &self.extensions {
                ext.cfmt(c, f)?;
                f.write_char(' ')?;
            }
            Ok(())
        }
    }
}

impl CDisplay<&Config> for Extension<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Extension::ServerName { hostname } => {
                write!(
                    f,
                    "{}SNI={}{}",
                    c.color.syntax(),
                    c.color.reset(),
                    String::from_utf8_lossy(hostname),
                )
            }
            Extension::Unknown(x, data) => {
                if c.vis.tls >= DetailLevel::Complete {
                    write!(
                        f,
                        "{}Unknown({}{x}{})={}{}",
                        c.color.syntax(),
                        c.color.rare_option(),
                        c.color.syntax(),
                        c.color.hex(),
                        data.encode_hex::<String>(),
                    )
                } else {
                    write!(
                        f,
                        "{}Unknown({}{x}{})",
                        c.color.syntax(),
                        c.color.rare_option(),
                        c.color.syntax()
                    )
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone, Default)]
pub enum ParsingState {
    #[default]
    Generic,
    EncryptedExtensions,
}

mod parse {
    use super::{
        CipherSuite, ClientHello, CompressionMethod, Extension, HandshakeMsg, ParsingState, Record,
        ServerHello, SessionID, Tls13,
    };

    use nom::{
        bytes::complete::{tag, take},
        combinator::all_consuming,
        multi::{length_data, length_value, many0, many1},
        number::complete::{be_u16, be_u24, be_u8},
        sequence::{preceded, tuple, Tuple},
        IResult, Parser,
    };

    pub fn tls13<'i>(state: &mut ParsingState, mut i: &'i [u8]) -> IResult<&'i [u8], Tls13<'i>> {
        let mut records = vec![];
        loop {
            match record(*state, i) {
                Ok((o, v)) => {
                    // The (normal) handshake always is ServerHello -> ChangeCipherSpec
                    // -> EncryptedExtensions. This might be the only way to distinguish
                    // that from normal encrypted records.
                    match v {
                        Record::Handshake(HandshakeMsg::ServerHello(_)) => {
                            *state = ParsingState::EncryptedExtensions
                        }
                        Record::ChangeCipherSpec => {}
                        _ => *state = ParsingState::Generic,
                    }
                    records.push(v);
                    i = o;
                }
                Err(e) => {
                    // I'm not sure if this is correct, fatal errors should
                    // perhaps be forwarded. But I'm not aware of an easy way to
                    // distinguish them.
                    if records.is_empty() {
                        return Err(e);
                    } else {
                        return Ok((i, Tls13 { records }));
                    }
                }
            }
        }
    }
    fn extension(i: &[u8]) -> IResult<&[u8], Extension> {
        // We could do this with the `alt` parser, but I prefer it this way.
        let (i, (extension_type, len)) = (be_u16, be_u16).parse(i)?;
        let (o, data) = take(len)(i)?;

        // TODO: Parse these (or at least a subset)
        let ext = match extension_type {
            0 => {
                // This will break should there be a new type in the future. But for
                // now this is enough.
                let hostname = all_consuming(length_value(
                    be_u16,
                    all_consuming(preceded(
                        tag("\x00"), // Currently TLS only has Hostnames as SNI.
                        length_data(be_u16),
                    )),
                ))(data)?
                .1;
                Extension::ServerName { hostname }
            }
            // 1 => Extension::MaxFragmentLength,
            // 5 => Extension::StatusRequest,
            // 10 => Extension::SupportedGroups,
            // 13 => Extension::SignatureAlgorithms,
            // 14 => Extension::UseSRTP,
            // 15 => Extension::Heartbeat,
            // 16 => Extension::ApplicationLayerProtocolNegotiation,
            // 18 => Extension::SignedCertificateTimestamp,
            // 19 => Extension::ClientCertificateType,
            // 20 => Extension::ServerCertificateType,
            // 21 => Extension::Padding,
            // 41 => Extension::PreSharedKey,
            // 42 => Extension::EarlyData,
            // 43 => Extension::SupportedVersions,
            // 44 => Extension::Cookie,
            // 45 => Extension::PskKeyExchangeModes,
            // 47 => Extension::CertificateAuthorities,
            // 48 => Extension::OidFilters,
            // 49 => Extension::PostHandshakeAuth,
            // 50 => Extension::SignatureAlgorithmsCert,
            // 51 => Extension::KeyShare,
            _ => Extension::Unknown(extension_type, data),
        };
        Ok((o, ext))
    }

    fn client_hello(i: &[u8]) -> IResult<&[u8], ClientHello<'_>> {
        let cipher_suites = many1(be_u16.map(CipherSuite));
        let compression_methods = many1(be_u8.map(CompressionMethod));

        let (
            o,
            (
                _client_version,
                _random,
                legacy_session_id,
                cipher_suites,
                compression_methods,
                extensions,
            ),
        ) = tuple((
            tag(b"\x03\x03"),
            take(32usize),
            length_data(be_u8),
            length_value(be_u16, cipher_suites),
            length_value(be_u8, compression_methods),
            length_value(be_u16, many0(extension)),
        ))(i)?;

        Ok((
            o,
            ClientHello {
                legacy_session_id: SessionID(legacy_session_id),
                cipher_suites,
                compression_methods,
                extensions,
            },
        ))
    }

    fn server_hello(i: &[u8]) -> IResult<&[u8], ServerHello<'_>> {
        let (
            o,
            (
                _client_version,
                _random,
                legacy_session_id,
                cipher_suite,
                compression_method,
                extensions,
            ),
        ) = tuple((
            tag(b"\x03\x03"),
            take(32usize),
            length_data(be_u8),
            be_u16.map(CipherSuite),
            be_u8.map(CompressionMethod),
            length_value(be_u16, many0(extension)),
        ))(i)?;

        Ok((
            o,
            ServerHello {
                legacy_session_id: SessionID(legacy_session_id),
                cipher_suite,
                compression_method,
                extensions,
            },
        ))
    }

    fn handshake(i: &[u8]) -> IResult<&[u8], HandshakeMsg> {
        let (i, (handshake_type, len)) = (be_u8, be_u24).parse(i)?;
        let (i, data) = take(len)(i)?;

        let msg = match handshake_type {
            1 => HandshakeMsg::ClientHello(all_consuming(client_hello)(data)?.1),
            2 => HandshakeMsg::ServerHello(all_consuming(server_hello)(data)?.1),
            // 4 => NewSessionTicket,
            // 5 => EndOfEarlyData,
            // 8 => EncryptedExtensions,
            // 11 => Certificate,
            // 13 => CertificateRequest,
            // 15 => CertificateVerify,
            // 20 => Finished,
            // 24 => KeyUpdate,
            // 254 => MessageHash,
            x => HandshakeMsg::NotImplemented(x),
        };
        Ok((i, msg))
    }

    const AUTH_TAG_LEN: u16 = 16;
    const ACTUAL_RECORD_TYPE_LEN: u16 = 1;

    fn record(expected: ParsingState, i: &[u8]) -> IResult<&[u8], Record<'_>> {
        // Record header
        let (i, (record_type, protocol_version, len)) = (be_u8, be_u16, be_u16).parse(i)?;
        // > MUST be set to 0x0303 for all records generated by a TLS 1.3
        // > implementation other than an initial ClientHello (i.e., one not
        // > generated after a HelloRetryRequest), where it MAY also be 0x0301
        // > for compatibility purposes.
        if protocol_version != 0x0301 && protocol_version != 0x0303 {
            dbg!(protocol_version);
            todo!("Not TLS 1.3")
        }
        let (i, data) = take(len)(i)?;

        let record = match record_type {
            // 0 => Invalid,
            20 => {
                all_consuming(tag("\x01"))(data)?;
                Record::ChangeCipherSpec
            }
            // 21 => Alert,
            22 => Record::Handshake(all_consuming(handshake)(data)?.1),
            23 => {
                match expected {
                    ParsingState::Generic => Record::NotImplemented(23), // ApplicationData
                    ParsingState::EncryptedExtensions => Record::EncryptedExtensions {
                        max_len: len
                            .saturating_sub(AUTH_TAG_LEN)
                            .saturating_sub(ACTUAL_RECORD_TYPE_LEN),
                    },
                }
            }
            x => Record::NotImplemented(x), // TODO: Implement
        };
        Ok((i, record))
    }
}
