//! `opngw-apn`, the push relay behind `apn.opngw.com` (ADR-0163 §3 in opngw): it wakes the opngw
//! apps through APNs for self-hosted installations without learning anything about them.

pub mod api;
pub mod apns;
pub mod config;
pub mod live;
pub mod ratelimit;
pub mod seal;
pub mod signature;
pub mod store;
