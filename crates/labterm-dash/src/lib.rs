//! Dashboards for clusters and (later) Docker hosts.
//!
//! Everything here is sans-IO and builds for `wasm32-unknown-unknown`, so the desktop, the mobile
//! apps and Labterm Web read and draw the same thing. The caller moves the bytes: it runs the
//! [`kubectl`] script over SSH, or sends the [`api`] requests through a TLS connection, and hands
//! the answers back. The result is a [`model::Dashboard`], which every client renders the same
//! way and which future dashboard plugins fill too.
//!
//! Reading only: nothing here builds a request that changes a cluster.

#![forbid(unsafe_code)]

pub mod api;
pub mod docker;
pub mod explain;
pub mod http;
pub mod kube;
pub mod kubeconfig;
pub mod kubectl;
pub mod labdex;
pub mod model;
pub mod policies;
mod problems;
pub mod quantity;
pub mod reach;
pub mod relations;
pub mod resources;
pub mod time;
pub mod tools;
mod views;

pub use model::{Card, Cell, Column, Dashboard, Detail, Row, State, Table};

/// Why a dashboard could not be read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("the answer could not be read: {0}")]
    Parse(String),
}

pub type Result<T> = std::result::Result<T, Error>;
