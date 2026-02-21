use std::{
    collections::{hash_map::Entry, HashMap, VecDeque},
    fmt::Display,
    io::Write as _,
};

use hex::ToHex;
use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u32, be_u8},
    sequence::Tuple,
    IResult,
};

use crate::{
    config::{Config, DetailLevel},
    fmt_with_ctx::{CDisplay, CWith},
    state::LinkKey,
};

#[derive(Debug, Clone)]
pub struct TCP<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    pub seq_num: u32,
    pub options: Vec<TcpOption<'a>>,
}

/// Does not include NOP and kind=0
// See https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml#tcp-parameters-1
#[derive(Debug, Copy, Clone)]
pub enum TcpOption<'a> {
    Timestamps {
        timestamp_sent: u32,
        timestamp_last_received: u32,
    },
    Unknown {
        kind: u8,
        data: &'a [u8],
    },
}

impl CDisplay<&Config> for TcpOption<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpOption::Timestamps {
                timestamp_sent,
                timestamp_last_received,
            } => write!(
                f,
                "{}Timestamps({timestamp_sent}, {timestamp_last_received}){}",
                c.color.common_options(),
                c.color.reset()
            ),
            TcpOption::Unknown { kind, data } => {
                write!(
                    f,
                    "{kind}({}{}{})",
                    c.color.hex(),
                    data.encode_hex::<String>(),
                    c.color.reset()
                )
            }
        }
    }
}

impl TCP<'_> {
    pub fn is_syn(&self) -> bool {
        self.flags & 0x02 > 0
    }
    pub fn is_ack(&self) -> bool {
        self.flags & 0x10 > 0
    }
}

impl TCP<'_> {
    pub fn fmt_ports(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}{}->{}{} ",
            self.src_port,
            c.color.syntax(),
            c.color.reset(),
            self.dst_port
        )
    }

    pub fn fmt_details(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        c.color.flags().fmt(f)?;
        if self.flags & 0x80 > 0 {
            write!(f, "C")?;
        }
        if self.flags & 0x40 > 0 {
            write!(f, "E")?;
        }
        if self.flags & 0x20 > 0 {
            write!(f, "U")?;
        }
        if self.flags & 0x08 > 0 {
            write!(f, "P")?;
        }
        if self.flags & 0x04 > 0 {
            write!(f, "R")?;
        }
        if self.is_syn() {
            write!(f, "S")?;
        }
        if self.flags & 0x01 > 0 {
            write!(f, "F")?;
        }
        if self.is_ack() {
            write!(f, ".")?;
        }
        c.color.reset().fmt(f)?;
        if c.vis.transport_layer >= DetailLevel::Complete {
            for opt in &self.options {
                write!(f, " {}", opt.with(c))?;
            }
        }
        Ok(())
    }
}

impl CDisplay<&Config> for TCP<'_> {
    fn cfmt(&self, c: &Config, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_ports(c, f)?;
        self.fmt_details(c, f)
    }
}

fn option(i: &[u8]) -> IResult<&[u8], Option<TcpOption<'_>>> {
    let (i, kind) = be_u8(i)?;
    match kind {
        0 => return Ok((&[], None)), // End of operations
        1 => return Ok((i, None)),   // NOP
        _ => {}
    };
    let (i, len) = be_u8(i)?;
    let (i, opt_data) = take(len - 2)(i)?;

    let opt = match kind {
        0 | 1 => unreachable!(),
        8 => {
            // See https://www.rfc-editor.org/rfc/rfc7323.html#section-3
            let (_, (timestamp_sent, timestamp_last_received)) =
                (be_u32, be_u32).parse(opt_data)?;
            TcpOption::Timestamps {
                timestamp_sent,
                timestamp_last_received,
            }
        }
        _ => {
            // Unknown option, according to the specs we ought to ignore it
            // without error.
            TcpOption::Unknown {
                kind,
                data: opt_data,
            }
        }
    };

    Ok((i, Some(opt)))
}

/// tcp options do not have a length associated with them (separate field), so
/// this always consumes the entire input.
// There probably is a combinator to do this, but I couldn't find it
fn options(mut i: &[u8]) -> IResult<&[u8], Vec<TcpOption<'_>>> {
    let mut opts = vec![];

    while !i.is_empty() {
        let (o, opt) = option(i)?;
        i = o;
        if let Some(opt) = opt {
            opts.push(opt);
        }
    }
    Ok((&[], opts))
}

pub fn tcp(i: &[u8]) -> IResult<&[u8], TCP<'_>> {
    let (i, (src_port, dst_port)) = (be_u16, be_u16).parse(i)?;
    let (i, (seq_num, _ack_num)) = (be_u32, be_u32).parse(i)?;
    let (i, (data_offset_and_res, flags, _window)) = (be_u8, be_u8, be_u16).parse(i)?;
    let (i, (_checksum, _urgent)) = (be_u16, be_u16).parse(i)?;
    // TODO: options
    // TODO: data

    let data_offset = (data_offset_and_res & 0xf0) >> 2; // Bits contain number of 32-byte blocks

    let (i, opts) = take(data_offset - 5 * 4)(i)?;
    let (_, options) = options(opts)?;

    Ok((
        i,
        TCP {
            src_port,
            dst_port,
            flags,
            options,
            seq_num,
        },
    ))
}

#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct TcpReconstructKey {
    pub link: LinkKey,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Default)]
pub struct TcpReconstructor<S> {
    /// Each TCP connection has two entries, one for each direction.
    unprocessed_stream_data: HashMap<TcpReconstructKey, StreamState<S>>,
}

/// Note: There is a tiny chance this will fail. The two participants can ensure
/// no (sequence number overlapping) data is sent before the previous one was
/// acknowledged. Since we're an intermediary that only observes the network
/// traffic a malicious actor (or rare/unusual network situations) could result
/// in us reconstructing the packets in the wrong order if 2**32 bytes are sent
/// in a short duration. This is incredibly unlikely to happen but it is
/// technically theory possible.
struct StreamState<S> {
    unprocessed_data: Vec<u8>,
    next_sequence_number: u32,
    out_of_order_data: VecDeque<OutOfOrderEntry>,
    state: S,
}

impl<S: std::fmt::Debug> std::fmt::Debug for StreamState<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamState")
            .field(
                "unprocessed_data",
                &self.unprocessed_data.encode_hex::<String>(),
            )
            .field("next_sequence_number", &self.next_sequence_number)
            .field("out_of_order_data", &self.out_of_order_data)
            .field("state", &self.state)
            .finish()
    }
}

impl<S> StreamState<S> {
    fn extend(&mut self, data: &[u8]) {
        self.next_sequence_number = self.next_sequence_number.wrapping_add(data.len() as u32);
        self.unprocessed_data.extend_from_slice(data);
    }
    fn extend_vec(&mut self, mut data: Vec<u8>) {
        self.next_sequence_number = self.next_sequence_number.wrapping_add(data.len() as u32);
        self.unprocessed_data.append(&mut data);
    }
    fn take_consecutive_oor_packet(&mut self) -> Option<OutOfOrderEntry> {
        if self.out_of_order_data.front().map(|e| e.start_seq_number)
            == Some(self.next_sequence_number)
        {
            self.out_of_order_data.pop_front()
        } else {
            None
        }
    }
    pub fn append_payload<'s>(
        &'s mut self,
        seq_number: u32,
        payload: &'_ [u8],
    ) -> Option<ReconstructedData<'s, S>> {
        // This is not the TCP receive window, but it serves the same purpose:
        // Detecting which packets are old and which one are in the future. This
        let in_window = seq_number.wrapping_sub(self.next_sequence_number) < HALF_WAY;

        if seq_number == self.next_sequence_number {
            self.insert_unprocessed(payload)
        } else if !in_window {
            // Check if the packet happens to end within the window
            let offset = self.next_sequence_number.wrapping_sub(seq_number) as usize;
            if offset < payload.len() {
                self.insert_unprocessed(&payload[offset..])
            } else {
                dbg!(seq_number, self.next_sequence_number, in_window);
                dbg!("Drop packet if it is before the next sequence number.");
                None
            }
        } else {
            // Out-of-order, insert into the oor list
            match self
                .out_of_order_data
                .binary_search_by_key(&seq_number, |p| p.start_seq_number)
            {
                // TODO: It is unfortunately not this simple, as the new packet
                // may contain more data, which we need to add.
                Ok(_) => {
                    dbg!("Packet with this sequence number already exists, ignoring new packet");
                }
                Err(index) => {
                    self.insert_out_of_order(index, seq_number, payload);
                }
            }
            None
        }
    }

    fn insert_unprocessed(&mut self, payload: &[u8]) -> Option<ReconstructedData<'_, S>> {
        self.extend(payload);

        if let Some(e) = self.take_consecutive_oor_packet() {
            self.extend_vec(e.data);
        }

        // Don't bother giving out empty payloads (e.g. when receiving
        // ACKs).
        if self.unprocessed_data.is_empty() {
            None
        } else {
            Some(ReconstructedData(self))
        }
    }

    // This function is a mess, but so far I couldn't come up with a better implementation.
    fn insert_out_of_order(&mut self, index: usize, seq_number: u32, data: &[u8]) {
        // Get index by swapping it with a dummy value
        let mut after: Option<OutOfOrderEntry> = None;
        if let Some(a) = self.out_of_order_data.get_mut(index) {
            std::mem::swap(a, after.as_mut().unwrap())
        }
        let has_after = after.is_some();

        // Get index-1 as mutable ref
        let before = index
            .checked_sub(1)
            .and_then(|i| self.out_of_order_data.get_mut(i));

        match before {
            Some(before) => {
                // Merge into before (and cleanup after us, we cannot leave our dummy
                // element in the vec).
                match try_tripple_merge(before, seq_number, data, after) {
                    Change::Nothing => {
                        // We actually have nothing to do, as this can only
                        // happen when after is None.
                        assert!(!has_after)
                    }
                    Change::Insert(value, mut after) => {
                        if let Some(a) = self.out_of_order_data.get_mut(index) {
                            std::mem::swap(&mut after, a)
                        }
                        self.out_of_order_data.insert(index, value)
                    }
                    Change::InsertNoAfter(mut value) => {
                        if let Some(a) = self.out_of_order_data.get_mut(index) {
                            std::mem::swap(&mut value, a)
                        }
                    }
                    Change::SwapAfter(mut value) => match self.out_of_order_data.get_mut(index) {
                        Some(a) => std::mem::swap(&mut value, a),
                        None => {
                            self.out_of_order_data.remove(index);
                        }
                    },
                    Change::DeleteAfter => {
                        self.out_of_order_data.remove(index);
                    }
                }
            }
            None => {
                let mut to_insert = OutOfOrderEntry {
                    start_seq_number: seq_number,
                    data: data.to_vec(),
                };
                match after {
                    Some(after) => {
                        match try_merge(&mut to_insert, after.start_seq_number, &after.data) {
                            Some(_) => self.out_of_order_data.push_front(to_insert),
                            None => {
                                if let Some(a) = self.out_of_order_data.get_mut(index) {
                                    std::mem::swap(&mut to_insert, a)
                                }
                            }
                        }
                    }
                    None => self.out_of_order_data.push_front(to_insert),
                }
            }
        }
    }
}

fn try_tripple_merge(
    before: &mut OutOfOrderEntry,
    seq_number: u32,
    data: &[u8],
    after: Option<OutOfOrderEntry>,
) -> Change {
    let to_insert = try_merge(before, seq_number, data);
    match (to_insert, after) {
        (None, None) => Change::Nothing,
        (None, Some(after)) => match try_merge(before, after.start_seq_number, &after.data) {
            Some(_) => Change::SwapAfter(after),
            None => Change::DeleteAfter,
        },
        (Some(v), None) => Change::InsertNoAfter(v),
        (Some(mut v), Some(after)) => {
            match try_merge(&mut v, after.start_seq_number, &after.data) {
                Some(_) => Change::Insert(v, after),
                None => Change::SwapAfter(v),
            }
        }
    }
}

enum Change {
    Nothing,
    Insert(OutOfOrderEntry, OutOfOrderEntry),
    InsertNoAfter(OutOfOrderEntry),
    SwapAfter(OutOfOrderEntry),
    DeleteAfter,
}

const HALF_WAY: u32 = u32::MAX >> 1;

fn try_merge(left: &mut OutOfOrderEntry, seq_right: u32, right: &[u8]) -> Option<OutOfOrderEntry> {
    // Normalize sequence number to allow comparisons (adjusted_seq_left is
    // always at 0)
    let adjusted_seq_right = seq_right.wrapping_sub(left.start_seq_number) as usize;
    if adjusted_seq_right > left.data.len() {
        // No overlap and not consequtive
        Some(OutOfOrderEntry {
            start_seq_number: seq_right,
            data: right.to_vec(),
        })
    } else {
        let start = left.data.len() - adjusted_seq_right;
        if start < right.len() {
            left.data.extend_from_slice(&right[start..]);
        }
        None
    }
}

#[derive(Default, PartialEq, Eq)]
struct OutOfOrderEntry {
    start_seq_number: u32,
    data: Vec<u8>,
}

impl std::fmt::Debug for OutOfOrderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutOfOrderEntry")
            .field("start_seq_number", &self.start_seq_number)
            .field("data", &self.data.encode_hex::<String>())
            .finish()
    }
}

/// IPv4 reconstructing works by storing partial packets until all fragments
/// have been received. This doesn't work for TCP because any packet/data
/// boundries are on the layer above TCP (e.g. TLS records). Instead we append
/// the received payload (such that it is a consecutive slice of data) IN THE
/// RIGHT ORDER and then give it to the parser one layer higher. This also means
/// we may have to temporarily store packets that are in the future. This is
/// normally done by the kernel.
impl<S: Default> TcpReconstructor<S> {
    /// Ideally send all packets to this function, even if they contain no data.
    /// At the very least the following packets are needed:
    /// - SYN (to know the start sequence numbers),
    /// - PUSH (to get the data itself and updating the sequence numbers).
    /// - Other packets that have flags other than ACK (they increment the sequence number).
    pub fn reconstruct<'s, 'new>(
        &'s mut self,
        link: LinkKey,
        tcp: &'new TCP<'_>,
        payload: &'new [u8],
    ) -> Option<ReconstructedData<S>> {
        let key = TcpReconstructKey {
            link,
            src_port: tcp.src_port,
            dst_port: tcp.dst_port,
        };
        let entry = self.unprocessed_stream_data.entry(key);
        match (entry, tcp.is_syn()) {
            (Entry::Occupied(_), true) => {
                // TODO: We should handle this better, depending on when we last
                // received a packet on the old connection we may want to clean
                // it up. For now we need this to not panic, as loopback packets
                // are processed twice.
                dbg!("TCP connection was re-created, ignoring syn packet");
                None
            }
            (Entry::Occupied(entry), false) => {
                entry.into_mut().append_payload(tcp.seq_num, payload)
            }
            (Entry::Vacant(entry), true) => {
                dbg!("Inserting entry");
                let entry = entry.insert(StreamState {
                    unprocessed_data: payload.to_vec(), // Unless I' mistaken this is always empty for properly implemented TCP.
                    next_sequence_number: tcp.seq_num.wrapping_add(1),
                    out_of_order_data: VecDeque::default(),
                    state: S::default(),
                });
                if payload.len() > 0 {
                    Some(ReconstructedData(entry))
                } else {
                    None
                }
            }
            (Entry::Vacant(_), false) => {
                write!(
                    std::io::stderr(),
                    "TCP Reconstruct: Ignoring packet we haven't seen syn for\n"
                )
                .unwrap();
                None
            }
        }
    }
}

#[derive(Debug)]
pub struct ReconstructedData<'a, S>(&'a mut StreamState<S>);

impl<S> AsMut<[u8]> for ReconstructedData<'_, S> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0.unprocessed_data
    }
}
impl<S> AsRef<[u8]> for ReconstructedData<'_, S> {
    fn as_ref(&self) -> &[u8] {
        &self.0.unprocessed_data
    }
}

impl<S> ReconstructedData<'_, S> {
    pub fn state(&self) -> &S {
        &self.0.state
    }

    pub fn set_state(&mut self, s: S) {
        self.0.state = s;
    }

    /// Marks the first `byte_count` bytes of `self.data` as received.
    ///
    /// Technically we could give away ownership of the Vec and create a new one
    /// for us, but that would require unsafe code, as we don't know where to
    /// split the vec before the reference is created. This unfortunately means
    /// all the data needs to be copied out of the vec before this can be
    /// called, as the caller cannot hold a reference while calling this.
    pub fn acknowledge(self, byte_count: usize) {
        self.0.unprocessed_data = self.0.unprocessed_data.split_off(byte_count);
    }

    /// An alternative API (I don't know which one I want to use, yet), where
    /// you put back what you didn't use. This one allows improper use, as it is
    /// possible to modify the bytes before putting them back.
    pub fn take_all(&mut self) -> Vec<u8> {
        let mut out = vec![];
        std::mem::swap(&mut self.0.unprocessed_data, &mut out);
        out
    }
    /// # Correct usage
    /// Data must contain the (unmodified, consecutive) tail end the data
    /// returned from `take_all`.
    pub fn put_back(&mut self, data: Vec<u8>) {
        self.0.unprocessed_data = data;
    }
}

#[cfg(test)]
mod test {
    use crate::protocols::tls13::ParsingState;

    use super::{try_merge, OutOfOrderEntry, ReconstructedData, StreamState};

    fn run_try_merge(
        left_seq: u32,
        left: &[u8],
        right_seq: u32,
        right: &[u8],
        expect_seq: u32,
        expect: &[u8],
        expect_ret: Option<OutOfOrderEntry>,
    ) {
        let mut left = OutOfOrderEntry {
            start_seq_number: left_seq,
            data: left.to_vec(),
        };
        let ret = try_merge(&mut left, right_seq, right);
        assert_eq!(left.start_seq_number, expect_seq);
        assert_eq!(&left.data, expect);
        assert_eq!(ret, expect_ret);
    }

    #[test]
    fn try_merge_same() {
        run_try_merge(0, b"abc", 0, b"abc", 0, b"abc", None);
    }
    #[test]
    fn try_merge_same_extended() {
        run_try_merge(0, b"abc", 0, b"abcdef", 0, b"abcdef", None);
    }
    #[test]
    fn try_merge_same_shorter() {
        run_try_merge(0, b"abc", 0, b"ab", 0, b"abc", None);
    }
    #[test]
    fn try_merge_overlap() {
        run_try_merge(0, b"abc", 2, b"c", 0, b"abc", None);
    }
    #[test]
    fn try_merge_overlap_extended() {
        run_try_merge(0, b"abc", 2, b"cdef", 0, b"abcdef", None);
    }
    #[test]
    fn try_merge_overlap_shorter() {
        run_try_merge(0, b"abcdef", 2, b"cd", 0, b"abcdef", None);
    }
    #[test]
    fn try_merge_adjacent() {
        run_try_merge(0, b"abc", 3, b"de", 0, b"abcde", None);
    }
    #[test]
    fn try_merge_small_gap() {
        run_try_merge(
            0,
            b"abc",
            4,
            b"efg",
            0,
            b"abc",
            Some(OutOfOrderEntry {
                start_seq_number: 4,
                data: b"efg".to_vec(),
            }),
        );
    }
    #[test]
    fn try_merge_larger_gap() {
        run_try_merge(
            0,
            b"abc",
            10,
            b"efg",
            0,
            b"abc",
            Some(OutOfOrderEntry {
                start_seq_number: 10,
                data: b"efg".to_vec(),
            }),
        );
    }

    #[track_caller]
    fn assert_some<S>(r: Option<ReconstructedData<'_, S>>, data: &[u8]) {
        assert_eq!(r.unwrap().as_ref(), data);
    }

    #[track_caller]
    fn assert_none<S>(r: Option<ReconstructedData<'_, S>>) {
        assert!(r.is_none())
    }

    #[test]
    fn append_state_basic() {
        let mut state = StreamState {
            unprocessed_data: vec![],
            next_sequence_number: 0,
            out_of_order_data: Default::default(),
            state: ParsingState::default(),
        };
        assert_some(state.append_payload(0, b"abc"), b"abc");
        assert_some(state.append_payload(3, b"def"), b"abcdef");
        assert_none(state.append_payload(3, b"def"));
        assert_some(state.append_payload(5, b"fgh"), b"abcdefgh");
    }
}
