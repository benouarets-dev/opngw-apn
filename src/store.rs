//! Installations in SQLite: a random id, the Ed25519 public key, counters and a block flag.
//! Nothing about people, servers or content.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

/// One registered control plane, known only by its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    /// Random id handed out at registration.
    pub id: String,
    /// Raw 32-byte Ed25519 public key.
    pub public_key: Vec<u8>,
    /// Set by an operator against abuse (`opngw-apn block <id>`).
    pub blocked: bool,
}

/// The installation store.
#[derive(Debug)]
pub struct Store {
    db: Mutex<Connection>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Store {
    /// Opens (and creates) the database at `path`; `:memory:` for tests.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let db = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS installations (
               id TEXT PRIMARY KEY,
               public_key BLOB NOT NULL UNIQUE,
               created_at INTEGER NOT NULL,
               last_push_at INTEGER,
               pushes INTEGER NOT NULL DEFAULT 0,
               blocked INTEGER NOT NULL DEFAULT 0
             );",
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock only means a panic during a statement; the connection is still usable.
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a public key, or returns the id it already has (registration is idempotent).
    pub fn register(&self, id: &str, public_key: &[u8]) -> Result<String, String> {
        let db = self.db();
        db.execute(
            "INSERT INTO installations (id, public_key, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (public_key) DO NOTHING",
            params![id, public_key, now()],
        )
        .map_err(|e| e.to_string())?;
        db.query_row(
            "SELECT id FROM installations WHERE public_key = ?1",
            params![public_key],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())
    }

    /// Looks an installation up by id.
    pub fn get(&self, id: &str) -> Result<Option<Installation>, String> {
        self.db()
            .query_row(
                "SELECT id, public_key, blocked FROM installations WHERE id = ?1",
                params![id],
                |row| {
                    Ok(Installation {
                        id: row.get(0)?,
                        public_key: row.get(1)?,
                        blocked: row.get::<_, i64>(2)? != 0,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Counts a push.
    pub fn count_push(&self, id: &str) -> Result<(), String> {
        self.db()
            .execute(
                "UPDATE installations SET pushes = pushes + 1, last_push_at = ?2 WHERE id = ?1",
                params![id, now()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Blocks or unblocks an installation; false if there is none with this id.
    pub fn set_blocked(&self, id: &str, blocked: bool) -> Result<bool, String> {
        self.db()
            .execute(
                "UPDATE installations SET blocked = ?2 WHERE id = ?1",
                params![id, i64::from(blocked)],
            )
            .map(|n| n > 0)
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_is_idempotent_per_key() {
        let store = Store::open(Path::new(":memory:")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(store.register("a", &[1; 32]).as_deref(), Ok("a"));
        assert_eq!(store.register("b", &[1; 32]).as_deref(), Ok("a"));
        assert_eq!(store.register("c", &[2; 32]).as_deref(), Ok("c"));
        assert_eq!(store.set_blocked("a", true), Ok(true));
        assert_eq!(store.get("a").ok().flatten().map(|i| i.blocked), Some(true));
        assert_eq!(store.get("b"), Ok(None));
        assert_eq!(store.set_blocked("b", true), Ok(false));
    }
}
