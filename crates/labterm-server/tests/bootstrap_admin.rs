//! A bootstrap admin address (`LABTERM_ADMIN_EMAILS`) gets the admin role
//! only once its mailbox is proven, so nobody can claim it by signing up
//! first with an address the owner has not registered yet.
//!
//! Its own test binary: `admin_email()` is per binary, and here nobody else
//! may register it first.

mod common;

use common::*;
use reqwest::{Method, StatusCode};

#[tokio::test]
async fn bootstrap_admin_needs_a_verified_email() {
    let Some(s) = server().await else { return };
    if s.mailpit.is_none() {
        // Without a mailer every address counts as verified; nothing to test.
        return;
    }
    let mut admin = register_unverified(s, admin_email(), "pw-admin-1234567", None).await;
    assert!(!admin.session.user.email_verified);
    s.expect_status(
        Method::GET,
        "/admin/stats",
        Some(admin.token()),
        NOBODY,
        StatusCode::FORBIDDEN,
    )
    .await;

    verify_email(s, &mut admin).await;
    s.expect_status(
        Method::GET,
        "/admin/stats",
        Some(admin.token()),
        NOBODY,
        StatusCode::OK,
    )
    .await;
}
