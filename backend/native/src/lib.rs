//! fp_native: optional Rust kernels for Firmware Playground (spec section 30).
//!
//! Only operations that profiling showed to be slow in Python live here (see
//! `backend/perf/README.md`). Each one has a Python twin in `app/`, which stays the
//! reference implementation and the fallback when this module is not built.
//! Every function takes any read-only, C-contiguous byte buffer (bytes, mmap,
//! memoryview) without copying, and releases the GIL while it runs.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

pub mod cdc;
pub mod strings;

/// Runs `f` over the bytes of `obj` with the GIL released.
fn with_bytes<R: Send>(py: Python<'_>, obj: &Bound<'_, PyAny>, f: impl FnOnce(&[u8]) -> R + Send) -> PyResult<R> {
    let buf = PyBuffer::<u8>::get(obj)?;
    if !buf.is_c_contiguous() {
        return Err(PyValueError::new_err("buffer must be C-contiguous"));
    }
    let len = buf.len_bytes();
    if len == 0 {
        return Ok(f(&[]));
    }
    let ptr = buf.buf_ptr() as usize;
    // SAFETY: `buf` holds a buffer export for the whole call, so the memory stays valid
    // and unmoved; it is only read. Python objects are not touched while detached.
    let result = py.detach(move || f(unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }));
    drop(buf);
    Ok(result)
}

/// Narrow (ASCII or UTF-8) printable runs starting in [start, stop).
/// Returns (list of (start, end, is_ascii), resume position).
#[pyfunction]
#[pyo3(signature = (data, min_length, start=0, stop=None))]
fn narrow_runs(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    min_length: usize,
    start: usize,
    stop: Option<usize>,
) -> PyResult<(Vec<(usize, usize, bool)>, usize)> {
    with_bytes(py, data, |b| strings::narrow_runs(b, min_length, start, stop.unwrap_or(b.len())))
}

/// Raw UTF-16 matches, before the one-byte ambiguity is resolved in Python.
#[pyfunction]
fn utf16_runs(py: Python<'_>, data: &Bound<'_, PyAny>, min_length: usize, little_endian: bool) -> PyResult<Vec<(usize, usize)>> {
    with_bytes(py, data, |b| strings::utf16_runs(b, min_length, little_endian))
}

/// Window end offsets (relative to `data`) whose rolling hash has its top bits clear.
#[pyfunction]
fn cdc_candidates(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    first_end: usize,
    table: Vec<u64>,
    mult: u64,
    window: usize,
    shift: u32,
) -> PyResult<Vec<i64>> {
    let table: [u64; 256] = table
        .try_into()
        .map_err(|_| PyValueError::new_err("table must have 256 entries"))?;
    if shift >= 64 {
        return Err(PyValueError::new_err("shift must be below 64"));
    }
    with_bytes(py, data, |b| cdc::candidates(b, first_end, &table, mult, window, shift))
}

/// Leftmost-longest, non-overlapping multi-pattern search: the same matches as
/// `re.finditer` over an alternation of the patterns sorted longest first.
#[pyclass(frozen, module = "fp_native")]
struct MagicFinder {
    ac: AhoCorasick,
}

#[pymethods]
impl MagicFinder {
    #[new]
    fn new(patterns: Vec<Vec<u8>>) -> PyResult<Self> {
        if patterns.is_empty() || patterns.iter().any(|p| p.is_empty()) {
            return Err(PyValueError::new_err("patterns must be non-empty"));
        }
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { ac })
    }

    /// (offset, pattern index) of each match that starts before `limit`.
    #[pyo3(signature = (data, limit=None))]
    fn find(&self, py: Python<'_>, data: &Bound<'_, PyAny>, limit: Option<usize>) -> PyResult<Vec<(usize, usize)>> {
        with_bytes(py, data, |b| {
            let limit = limit.unwrap_or(b.len());
            self.ac
                .find_iter(b)
                .take_while(|m| m.start() < limit)
                .map(|m| (m.start(), m.pattern().as_usize()))
                .collect()
        })
    }
}

#[pymodule]
fn fp_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(narrow_runs, m)?)?;
    m.add_function(wrap_pyfunction!(utf16_runs, m)?)?;
    m.add_function(wrap_pyfunction!(cdc_candidates, m)?)?;
    m.add_class::<MagicFinder>()?;
    Ok(())
}
