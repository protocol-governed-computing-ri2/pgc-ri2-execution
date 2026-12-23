//! Presentation only. Receives a directory, the already authorized tasks,
//! entry declarations and public results. No store, snapshot, host or server access.
use crate::{Map, Value, encode, esc, words};
use pgc_ri2_runtime::Operation;

pub(crate) mod forms;
pub(crate) mod layout;
pub(crate) mod tables;

pub(crate) struct Service<'a> {
    pub name: String,
    pub subjects: &'a str,
}

pub(crate) fn title(public: &str) -> String {
    words(public.rsplit('.').next().unwrap_or(public))
}
