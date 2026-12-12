// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Kavrion-Commercial
// Copyright (C) 2026 Kavrion - X - Xscriptor

use crate::KmaError;

pub(crate) fn u16_at(data: &[u8], offset: usize) -> Result<u16, KmaError> {
    let bytes = array_at::<2>(data, offset)?;
    Ok(u16::from_le_bytes(bytes))
}

pub(crate) fn u32_at(data: &[u8], offset: usize) -> Result<u32, KmaError> {
    let bytes = array_at::<4>(data, offset)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(crate) fn u64_at(data: &[u8], offset: usize) -> Result<u64, KmaError> {
    let bytes = array_at::<8>(data, offset)?;
    Ok(u64::from_le_bytes(bytes))
}

pub(crate) fn i64_at(data: &[u8], offset: usize) -> Result<i64, KmaError> {
    let bytes = array_at::<8>(data, offset)?;
    Ok(i64::from_le_bytes(bytes))
}

fn array_at<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], KmaError> {
    let end = offset.checked_add(N).ok_or(KmaError::ArithmeticOverflow)?;
    let bytes = data.get(offset..end).ok_or(KmaError::Truncated)?;
    bytes.try_into().map_err(|_| KmaError::Truncated)
}

pub(crate) fn slice_at(data: &[u8], offset: usize, len: usize) -> Result<&[u8], KmaError> {
    let end = offset
        .checked_add(len)
        .ok_or(KmaError::ArithmeticOverflow)?;
    data.get(offset..end).ok_or(KmaError::Truncated)
}

/// Reads a NUL-terminated UTF-8 string starting at `offset`, scanning at most
/// `max_len` bytes. The bound keeps hostile string tables from turning name
/// parsing into quadratic work.
pub(crate) fn c_str_at(data: &[u8], offset: usize, max_len: usize) -> Result<&str, KmaError> {
    let tail = data.get(offset..).ok_or(KmaError::BadStringTable)?;
    let window_len = tail.len().min(max_len.saturating_add(1));
    let window = tail.get(..window_len).ok_or(KmaError::BadStringTable)?;
    let end = window
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(KmaError::BadStringTable)?;
    if end > max_len {
        return Err(KmaError::BadStringTable);
    }
    let bytes = window.get(..end).ok_or(KmaError::BadStringTable)?;
    core::str::from_utf8(bytes).map_err(|_| KmaError::BadStringTable)
}

pub(crate) fn usize_from_u64(value: u64) -> Result<usize, KmaError> {
    usize::try_from(value).map_err(|_| KmaError::ArithmeticOverflow)
}
