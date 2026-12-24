//! This machine's nix store, read-only: which paths may be shared, and their signed records.

use std::{
    collections::{HashMap, HashSet},
    fmt::{self, Display},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};

use crate::{
    narinfo::{NarInfo, Signed, Trust, parse_sha256},
    nix32::short,
};

/// Short hashes of the paths a machine offers.
pub type Holdings = HashSet<u64>;

/// What we offer, and to whom.
#[derive(Clone, Default)]
pub struct Stock {
    /// Signed by the main cache. For everybody in the swarm.
    pub official: Arc<Holdings>,
    /// The rest as well, if we are in unsafe mode. Only for those who are too.
    pub everything: Arc<Holdings>,
}

impl Display for Stock {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} paths", self.official.len())?;
        match self.everything.len() - self.official.len() {
            0 => Ok(()),
            more => write!(f, ", {more} more in unsafe mode"),
        }
    }
}

pub struct Store {
    db: Mutex<Connection>,
    path: PathBuf,
    dir: String,
    trust: Arc<Trust>,
}

const COLUMNS: &str = "select id, path, hash, narSize, deriver, sigs from ValidPaths";

impl Store {
    /// `db` is nix's database, `dir` is `/nix/store`.
    pub fn open(db: &Path, dir: &str, trust: Arc<Trust>) -> Result<Self> {
        Ok(Self { db: Mutex::new(connect(db)?), path: db.into(), dir: dir.into(), trust })
    }

    /// The record of one path, if we have the path and the main cache signed it. A path we built
    /// ourselves looks exactly like one we don't have, unless it is a question among machines that
    /// share `everything`.
    pub fn lookup(&self, store_hash: &str, everything: bool) -> Result<Option<Signed>> {
        let db = self.db.lock().unwrap();
        let first = format!("{}/{store_hash}-", self.dir);
        let after = format!("{}/{store_hash}.", self.dir); // "." comes right after "-"
        let row = db
            .prepare_cached(&format!("{COLUMNS} where path >= ? and path < ?"))?
            .query_row([first, after], read_row)
            .optional()?;
        Ok(row.and_then(|row| self.signed(&db, row, everything)))
    }

    fn signed(&self, db: &Connection, row: PathRow, everything: bool) -> Option<Signed> {
        let name = |path: &str| path.rsplit_once('/').map(|(_, name)| name.to_owned());
        let refs = db
            .prepare_cached("select path from Refs join ValidPaths on id = reference where referrer = ? order by path")
            .and_then(|mut query| query.query_map([row.id], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>())
            .ok()?;
        let store_hash = name(&row.path)?.get(..32)?.to_owned();
        // not the build recipes: they are most of the store, and every machine makes its own
        let everything = everything && !row.path.ends_with(".drv");
        let mut info = NarInfo {
            nar_hash: parse_sha256(&row.hash)?,
            nar_size: row.size,
            refs: refs.iter().filter_map(|path| name(path)).collect(),
            sigs: row.sigs.split_whitespace().map(Into::into).collect(),
            deriver: row.deriver.as_deref().and_then(name),
            path: row.path,
            file: None,
        };
        if let Some(swarm) = &self.trust.swarm
            && everything
        {
            info = swarm.sign(info);
        }
        self.trust.check(info, &store_hash, everything).ok()
    }

    pub fn inventory(&self) -> Result<Inventory> {
        Ok(Inventory { db: connect(&self.path)?, version: None, checked: HashMap::new() })
    }
}

/// Keeps the list of paths we may offer up to date.
pub struct Inventory {
    db: Connection,
    version: Option<i64>,
    /// Every path worth a look. If we may offer it: its short hash, and whether it is official.
    checked: HashMap<i64, Option<(u64, bool)>>,
}

impl Inventory {
    /// The current list, or `None` if nix's database did not change since the last call.
    pub fn refresh(&mut self, store: &Store) -> Result<Option<Stock>> {
        let version = self.db.pragma_query_value(None, "data_version", |row| row.get(0))?;
        if self.version == Some(version) {
            return Ok(None);
        }
        let everything = store.trust.swarm.is_some();
        let ids = self
            .db
            .prepare_cached("select id from ValidPaths where sigs != '' or (? and path not like '%.drv')")?
            .query_map([everything], |row| row.get(0))?
            .collect::<Result<HashSet<i64>, _>>()?;
        self.checked.retain(|id, _| ids.contains(id));
        for id in ids {
            if self.checked.contains_key(&id) {
                continue;
            }
            let row =
                self.db.prepare_cached(&format!("{COLUMNS} where id = ?"))?.query_row([id], read_row).optional()?;
            let signed = row.and_then(|row| store.signed(&self.db, row, everything));
            self.checked.insert(id, signed.map(|info| (short(info.store_hash()), info.official)));
        }
        self.version = Some(version);
        let offered = self.checked.values().flatten();
        Ok(Some(Stock {
            official: Arc::new(offered.clone().filter(|(_, official)| *official).map(|(hash, _)| *hash).collect()),
            everything: Arc::new(offered.map(|(hash, _)| *hash).collect()),
        }))
    }
}

struct PathRow {
    id: i64,
    path: String,
    hash: String,
    size: u64,
    deriver: Option<String>,
    sigs: String,
}

fn read_row(row: &Row) -> rusqlite::Result<PathRow> {
    Ok(PathRow {
        id: row.get(0)?,
        path: row.get(1)?,
        hash: row.get(2)?,
        size: row.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
        deriver: row.get(4)?,
        sigs: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
    })
}

fn connect(db: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("can't open nix's database {}", db.display()))?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(db)
}
