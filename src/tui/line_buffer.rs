//! Tools for putting text into an area (mainly useful when combined with a
//! Box).

use std::{
    collections::{vec_deque, VecDeque},
    ops::{Bound, Index, RangeBounds},
};

#[derive(Debug)]
pub struct LineBuffer<T> {
    head: usize,
    buf: VecDeque<T>,
}

impl<T> Default for LineBuffer<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Index<usize> for LineBuffer<T> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        self.buf.index(index - self.head)
    }
}

impl<T> IntoIterator for LineBuffer<T> {
    type Item = T;

    type IntoIter = vec_deque::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.buf.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a mut LineBuffer<T> {
    type Item = &'a mut T;
    type IntoIter = vec_deque::IterMut<'a, T>;

    fn into_iter(self) -> vec_deque::IterMut<'a, T> {
        self.buf.iter_mut()
    }
}

impl<T> LineBuffer<T> {
    pub fn new() -> Self {
        Self {
            head: 0,
            buf: VecDeque::default(),
        }
    }

    pub fn pop_front(&mut self) -> Option<T> {
        let old_head = self.buf.pop_front();
        self.head += 1;
        old_head
    }
    pub fn push_back(&mut self, value: T) {
        self.buf.push_back(value);
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    /// Inclusive
    pub fn head_idx(&self) -> usize {
        self.head
    }
    /// Inclusive
    pub fn tail_idx(&self) -> usize {
        self.head + self.buf.len()
    }
    pub fn range(&self, range: impl RangeBounds<usize>) -> vec_deque::Iter<'_, T> {
        // I'm not aware of a better way to do this.
        match (range.start_bound(), range.end_bound()) {
            (Bound::Included(s), Bound::Unbounded) => self.buf.range(s - self.head..),
            _ => unimplemented!(),
        }
    }
}
