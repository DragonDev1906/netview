use std::ops::{Bound, Index, RangeBounds};

use super::split_at_visible_raw;

pub struct Line {
    pub data: String,
    pub highlight: bool,
}

// Additional data to make implementing wrapping behavior and line-count
// calculations faster. We have to use a list of offsets instead of `&str` to
// not end up with a self-referential struct.
#[derive(Debug)]
pub struct ChunkedLine {
    pub highlight: bool,
    data: String,
    chunks: Vec<ChunkData>,
}

#[derive(Debug)]
struct ChunkData {
    start: usize, // Relative to the data start (not the previous chunk)
    len: usize,
    visible_len: usize,
}

// TODO: Implement re-chunking
impl ChunkedLine {
    pub fn new(line: Line, max_len: usize, start_col: usize) -> Self {
        // Working with &str would be nice, but it makes storing them a lot
        // harder. Converting the chunks to individual `String`s would work, but
        // recombining them if `max_len` changes is hard/impractical. Therefore
        // we store the byte offsets into the string. Even though it means the
        // risk of various indexing/off-by-one errors.

        ChunkedLine {
            chunks: compute_chunks(&line.data, max_len, start_col),
            highlight: line.highlight,
            data: line.data,
        }
    }

    pub fn resize(&mut self, max_len: usize, start_col: usize) {
        self.chunks = compute_chunks(&self.data, max_len, start_col)
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn chunk_range(&self, range: impl RangeBounds<usize>) -> &str {
        let end = match range.end_bound() {
            Bound::Included(pos) if *pos < self.chunks.len() => {
                self.chunks[*pos].start + self.chunks[*pos].len
            }
            Bound::Included(_) => panic!("out of bounds"),
            Bound::Excluded(pos) if *pos < self.chunks.len() => self.chunks[*pos].start,
            Bound::Excluded(pos) if *pos == self.chunks.len() => self.data.len(),
            Bound::Excluded(_) => panic!("out of bounds"),
            Bound::Unbounded => self.data.len(),
        };
        let start = match range.start_bound() {
            Bound::Included(pos) => self.chunks[*pos].start,
            Bound::Excluded(pos) => self.chunks[*pos + 1].start,
            Bound::Unbounded => 0,
        };
        &self.data[start..end]
    }

    pub fn at(&self, index: usize) -> (&str, usize) {
        // As far as I know this return type isn't possible with the `Index`
        // trait, hence a separate method. And a reference to both would require
        // copying the data.
        let chunk = &self.chunks[index];
        let s = &self.data[chunk.start..chunk.start + chunk.len];
        (s, chunk.visible_len)
    }
}

fn compute_chunks(data: &str, max_len: usize, start_col: usize) -> Vec<ChunkData> {
    let mut chunks = vec![];
    let mut pos = 0;
    while data.len() > pos {
        let split = split_at_visible_raw(&data[pos..], max_len, start_col);
        chunks.push(ChunkData {
            start: pos,
            len: split.len,
            visible_len: split.vis_len,
        });
        pos += split.len;
    }
    chunks
}

impl Index<usize> for ChunkedLine {
    type Output = str; // Second one is the visible_len

    fn index(&self, index: usize) -> &Self::Output {
        self.at(index).0
    }
}
