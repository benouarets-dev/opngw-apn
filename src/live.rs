//! Live Activities of sign-in requests (ADR-0163 addendum). The control plane names the token's
//! kind, the event, the deadline and, at the end, the final status; the relay builds a fixed
//! payload from that. It never carries a host, an account or a number: the app shows
//! "Sign-in request" when the host is null.

use std::time::{Duration, SystemTime};

use serde_json::json;

use crate::seal::Kind;

/// The Swift `ActivityAttributes` type the apps declare.
pub const ATTRIBUTES_TYPE: &str = "SignInActivity";
/// How long an ended activity stays on screen.
pub const DISMISS_AFTER: Duration = Duration::from_secs(30);
/// The alert of a start, the same for every request.
pub const START_TITLE: &str = "Sign-in request";
/// A deadline further away than this is refused: requests expire within minutes.
const MAX_AHEAD: Duration = Duration::from_hours(1);
/// A deadline further back than this is refused: an end comes soon after the request expired.
const MAX_BEHIND: Duration = Duration::from_hours(24);

/// The status a Live Activity shows, a fixed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Still waiting for an answer (start and update).
    Pending,
    /// Approved in the app.
    Approved,
    /// Denied (or a wrong number).
    Denied,
    /// Not answered in time.
    Expired,
}

impl Status {
    /// Parses the wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// What happens to the activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A new request, sent with a push-to-start token.
    Start,
    /// The state changed, sent with the activity's token.
    Update,
    /// The request was answered or expired, sent with the activity's token.
    End,
}

impl Event {
    /// Parses `start`, `update` or `end`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "start" => Some(Self::Start),
            "update" => Some(Self::Update),
            "end" => Some(Self::End),
            _ => None,
        }
    }

    /// The token kind this event needs.
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Start => Kind::LiveActivityStart,
            Self::Update | Self::End => Kind::LiveActivityUpdate,
        }
    }
}

/// A checked Live Activity push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivePush {
    /// The event.
    pub event: Event,
    /// The request's deadline, Unix seconds.
    pub expires_at: i64,
    /// The status shown.
    pub status: Status,
}

/// Why a Live Activity push is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The event, the token's kind and the named kind do not fit together.
    KindMismatch,
    /// A field is missing or out of range.
    BadRequest,
}

fn unix(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl LivePush {
    /// Checks a push against the token's sealed kind: `start` with a push-to-start token and
    /// status pending (or none); `update` with an activity token, pending; `end` with an activity
    /// token and a final status.
    pub fn check(
        sealed: Kind,
        named: Kind,
        event: Event,
        expires_at: i64,
        status: Option<Status>,
        now: SystemTime,
    ) -> Result<Self, Invalid> {
        if named != sealed || event.kind() != sealed {
            return Err(Invalid::KindMismatch);
        }
        let now = unix(now);
        let ahead = i64::try_from(MAX_AHEAD.as_secs()).unwrap_or(i64::MAX);
        let behind = i64::try_from(MAX_BEHIND.as_secs()).unwrap_or(i64::MAX);
        let past = if event == Event::Start {
            // A start for a request that already expired would show nothing worth answering.
            expires_at <= now
        } else {
            expires_at < now.saturating_sub(behind)
        };
        if past || expires_at > now.saturating_add(ahead) {
            return Err(Invalid::BadRequest);
        }
        let status = match (event, status) {
            (Event::Start | Event::Update, None | Some(Status::Pending)) => Status::Pending,
            (Event::End, Some(status)) if status != Status::Pending => status,
            _ => return Err(Invalid::BadRequest),
        };
        Ok(Self {
            event,
            expires_at,
            status,
        })
    }

    /// The fixed APNs payload (`apns-push-type: liveactivity`).
    #[must_use]
    pub fn payload(&self, now: SystemTime) -> String {
        let now = unix(now);
        let state = json!({ "expires_at": self.expires_at, "status": self.status.as_str() });
        let aps = match self.event {
            Event::Start => json!({
                "timestamp": now,
                "event": "start",
                "attributes-type": ATTRIBUTES_TYPE,
                "attributes": { "surface": null, "host": null },
                "content-state": state,
                "stale-date": self.expires_at,
                "alert": { "title": START_TITLE, "body": "Open the app to answer it." },
            }),
            Event::Update => json!({
                "timestamp": now,
                "event": "update",
                "content-state": state,
                "stale-date": self.expires_at,
            }),
            Event::End => json!({
                "timestamp": now,
                "event": "end",
                "content-state": state,
                "dismissal-date": now.saturating_add(
                    i64::try_from(DISMISS_AFTER.as_secs()).unwrap_or(0)
                ),
            }),
        };
        json!({ "aps": aps }).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_start_names_no_host_and_goes_stale_at_the_deadline() {
        let push = LivePush::check(
            Kind::LiveActivityStart,
            Kind::LiveActivityStart,
            Event::Start,
            1_000_120,
            None,
            at(1_000_000),
        );
        let payload: serde_json::Value =
            serde_json::from_str(&push.map_or_default(|p| p.payload(at(1_000_000))))
                .unwrap_or_default();
        assert_eq!(
            payload,
            json!({ "aps": {
                "timestamp": 1_000_000,
                "event": "start",
                "attributes-type": "SignInActivity",
                "attributes": { "surface": null, "host": null },
                "content-state": { "expires_at": 1_000_120, "status": "pending" },
                "stale-date": 1_000_120,
                "alert": { "title": "Sign-in request", "body": "Open the app to answer it." },
            }})
        );
    }

    #[test]
    fn an_end_carries_the_status_and_dismisses_after_30_seconds() {
        for status in [Status::Approved, Status::Denied, Status::Expired] {
            let push = LivePush::check(
                Kind::LiveActivityUpdate,
                Kind::LiveActivityUpdate,
                Event::End,
                1_000_120,
                Some(status),
                at(1_000_050),
            );
            let payload: serde_json::Value =
                serde_json::from_str(&push.map_or_default(|p| p.payload(at(1_000_050))))
                    .unwrap_or_default();
            assert_eq!(payload["aps"]["event"], "end");
            assert_eq!(payload["aps"]["content-state"]["status"], status.as_str());
            assert_eq!(payload["aps"]["dismissal-date"], 1_000_080);
            assert!(payload["aps"].get("attributes").is_none());
        }
    }

    #[test]
    fn kinds_and_events_must_fit() {
        let now = at(1_000_000);
        let check = |sealed, named, event, status| {
            LivePush::check(sealed, named, event, 1_000_120, status, now).map(|_| ())
        };
        let start = Kind::LiveActivityStart;
        let update = Kind::LiveActivityUpdate;
        let mismatch = Err(Invalid::KindMismatch);
        assert_eq!(
            check(start, start, Event::End, Some(Status::Denied)),
            mismatch
        );
        assert_eq!(check(update, update, Event::Start, None), mismatch);
        assert_eq!(check(update, start, Event::Start, None), mismatch);
        assert_eq!(check(Kind::Alert, start, Event::Start, None), mismatch);
        assert_eq!(check(update, update, Event::Update, None), Ok(()));
        let bad = Err(Invalid::BadRequest);
        assert_eq!(check(update, update, Event::End, None), bad);
        assert_eq!(
            check(update, update, Event::End, Some(Status::Pending)),
            bad
        );
        assert_eq!(
            check(start, start, Event::Start, Some(Status::Approved)),
            bad
        );
        assert_eq!(
            LivePush::check(start, start, Event::Start, 1_000_000 + 7_200, None, now),
            Err(Invalid::BadRequest),
            "deadlines are minutes away, not hours"
        );
        assert_eq!(
            LivePush::check(start, start, Event::Start, 1_000_000, None, now),
            Err(Invalid::BadRequest),
            "a start needs a deadline in the future"
        );
        assert_eq!(
            check(update, update, Event::End, Some(Status::Expired)),
            Ok(())
        );
        assert_eq!(
            LivePush::check(
                update,
                update,
                Event::End,
                1_000_000 - 3_600,
                Some(Status::Expired),
                now
            )
            .map(|_| ()),
            Ok(()),
            "an end may come after the deadline"
        );
    }
}
