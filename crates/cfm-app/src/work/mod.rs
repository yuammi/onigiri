//! Desktop jobs. Persist receipts, never the input table, credentials or prompts.
pub mod assistant;
pub mod sheet;
use crate::{
    AppContext, CreateProfileRequest, ScreenWorkArea, UpsertGroupRequest, UpsertTagRequest,
};
use cfm_crypto::RedactedSecret;
use cfm_domain::{models::EngineKind, AppError};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use specta::Type;
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Deserialize, Type)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkItem {
    Launch {
        id: Uuid,
    },
    Stop {
        id: Uuid,
    },
    Edit {
        id: Uuid,
        revision: i64,
        patch: serde_json::Value,
    },
    Import {
        row: MigrationRow,
    },
    Backup {
        path: String,
        password: String,
    },
    Restore {
        path: String,
        parent: String,
        password: String,
    },
}
#[derive(Serialize, Deserialize, Type)]
pub struct MigrationRow {
    pub source: String,
    pub external: String,
    pub name: String,
    pub group: String,
    pub tags: Vec<String>,
    pub engine: EngineKind,
    pub notes: String,
    pub urls: Vec<String>,
    pub proxy: Option<Uuid>,
}
impl WorkItem {
    fn kind(&self) -> &'static str {
        match self {
            Self::Launch { .. } => "launch",
            Self::Stop { .. } => "stop",
            Self::Edit { .. } => "edit",
            Self::Import { .. } => "import",
            Self::Backup { .. } => "backup",
            Self::Restore { .. } => "restore",
        }
    }
}
#[derive(Serialize, Deserialize, Type, Clone)]
pub struct Receipt {
    pub id: Uuid,
    pub kind: String,
    pub created: i64,
    pub phase: String,
    pub total: u32,
    pub done: u32,
    pub failures: Vec<(u32, String)>,
}

#[derive(Default)]
pub struct WorkHub {
    active: Mutex<HashMap<Uuid, CancellationToken>>,
    serial: tokio::sync::Mutex<()>,
    pub chats: Mutex<HashMap<Uuid, CancellationToken>>,
}
const DB: &str = "database";
type Res<T> = Result<T, &'static str>;
fn code(e: AppError) -> &'static str {
    if e.params
        .get("reason")
        .is_some_and(|s| s == "revision_changed")
    {
        return "stale";
    }
    e.code.as_str()
}

fn journal(ctx: &AppContext) -> Res<std::sync::MutexGuard<'_, rusqlite::Connection>> {
    ctx.db().lock_conn().map_err(code)
}
fn save(ctx: &AppContext, report: &Receipt, new: bool) -> Res<()> {
    let db = journal(ctx)?;
    let data = serde_json::to_string(report).map_err(|_| DB)?;
    if new {
        db.execute(
            "INSERT INTO work_history VALUES(?1,?2)",
            (report.id.to_string(), data),
        )
        .map_err(|_| "duplicate")?;
        db.execute("DELETE FROM work_history WHERE rowid NOT IN (SELECT rowid FROM work_history ORDER BY rowid DESC LIMIT 50)",[]).map_err(|_|DB)?;
    } else {
        db.execute(
            "UPDATE work_history SET receipt=?2 WHERE id=?1",
            (report.id.to_string(), data),
        )
        .map_err(|_| DB)?;
    }
    Ok(())
}
impl WorkHub {
    pub fn history(&self, ctx: &AppContext) -> Res<Vec<Receipt>> {
        let db = journal(ctx)?;
        let mut stmt = db
            .prepare("SELECT receipt FROM work_history ORDER BY rowid DESC LIMIT 50")
            .map_err(|_| DB)?;
        let active = self.active.lock().map_err(|_| DB)?;
        let mut list = vec![];
        for r in stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|_| DB)?
        {
            let mut job: Receipt = serde_json::from_str(&r.map_err(|_| DB)?).map_err(|_| DB)?;
            if matches!(job.phase.as_str(), "running" | "waiting") && !active.contains_key(&job.id)
            {
                job.phase = "interrupted".into()
            }
            list.push(job);
        }
        Ok(list)
    }
    /// False means the job already finished or is no longer in this process.
    pub fn cancel(&self, id: Uuid) -> Res<bool> {
        for map in [&self.active, &self.chats] {
            let active = map.lock().map_err(|_| "worker")?;
            if let Some(token) = active.get(&id) {
                token.cancel();
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub async fn run(
        &self,
        ctx: Arc<AppContext>,
        id: Uuid,
        items: Vec<WorkItem>,
        screen: (Option<ScreenWorkArea>, Option<f64>),
    ) -> Res<Receipt> {
        let kind = items.first().ok_or("empty")?.kind();
        if items.len() > 2000
            || items.iter().any(|a| a.kind() != kind)
            || (matches!(kind, "backup" | "restore") && items.len() != 1)
        {
            return Err("invalid_job");
        }
        let token = CancellationToken::new();
        {
            let mut active = self.active.lock().map_err(|_| DB)?;
            if active.contains_key(&id) || active.len() >= 8 {
                return Err("busy");
            }
            active.insert(id, token.clone());
        }
        let mut report = Receipt {
            id,
            kind: kind.into(),
            created: chrono::Utc::now().timestamp_millis(),
            phase: "waiting".into(),
            total: items.len() as u32,
            done: 0,
            failures: vec![],
        };
        let run = async {
            save(&ctx, &report, true)?;
            let _guard = tokio::select! {
                guard=self.serial.lock()=>Some(guard),
                _=token.cancelled()=>None,
            };
            report.phase = "running".into();
            save(&ctx, &report, false)?;
            let mut saved = std::time::Instant::now();
            for (index, item) in items.into_iter().enumerate() {
                if token.is_cancelled() {
                    break;
                }
                if !ctx.vault().is_unlocked() && !matches!(item, WorkItem::Stop { .. }) {
                    report.failures.push((index as u32, "locked".into()));
                    break;
                }
                let outcome = match item {
                    WorkItem::Launch { id } => ctx
                        .profile_service()
                        .launch_profile_with_display_metrics(id, None, screen.0, screen.1)
                        .await
                        .map(|_| ())
                        .map_err(code),
                    WorkItem::Stop { id } => {
                        ctx.profile_service().stop_profile(id).await.map_err(code)
                    }
                    other => {
                        let ctx = ctx.clone();
                        let cancel = token.clone();
                        tokio::task::spawn_blocking(move || {
                            execute(&ctx, id, other, &|| cancel.is_cancelled())
                        })
                        .await
                        .map_err(|_| "worker")?
                    }
                };
                if let Err(reason) = outcome {
                    if token.is_cancelled() && matches!(kind, "backup" | "restore") {
                        break;
                    }
                    report.failures.push((index as u32, reason.to_string()))
                }
                report.done += 1;
                if saved.elapsed().as_millis() > 200 {
                    save(&ctx, &report, false)?;
                    saved = std::time::Instant::now()
                }
            }
            report.phase = if report.done < report.total {
                "cancelled"
            } else if report.failures.is_empty() {
                "finished"
            } else {
                "failed"
            }
            .into();
            save(&ctx, &report, false)?;
            Ok(report)
        }
        .await;
        self.active.lock().map_err(|_| DB)?.remove(&id);
        run
    }
}

fn execute(ctx: &Arc<AppContext>, job: Uuid, item: WorkItem, cancel: &dyn Fn() -> bool) -> Res<()> {
    match item {
        WorkItem::Edit {
            id,
            revision,
            patch,
        } => {
            let patch = serde_json::from_value(patch).map_err(|_| "invalid_patch")?;
            ctx.profile_service()
                .update_checked(id, patch, Some(revision))
                .map_err(code)?;
            Ok(())
        }
        WorkItem::Import { row } => import(ctx, row),
        WorkItem::Backup { path, password } => {
            let password = RedactedSecret::new(password);
            ctx.recover_stale_leases();
            cfm_storage::snapshot::save(ctx.paths(), ctx.db(), Path::new(&path), &password, cancel)
        }
        WorkItem::Restore {
            path,
            parent,
            password,
        } => cfm_storage::snapshot::restore(
            ctx.paths(),
            Path::new(&path),
            Path::new(&parent),
            &RedactedSecret::new(password),
            job,
            cancel,
        ),
        _ => Err("invalid_job"),
    }
}

fn import(ctx: &Arc<AppContext>, row: MigrationRow) -> Res<()> {
    if row.name.trim().is_empty()
        || row.name.len() > 512
        || row.tags.len() > 32
        || row.source.trim().is_empty()
    {
        return Err("invalid_row");
    }
    let svc = ctx.profile_service();
    let origin = if row.external.trim().is_empty() {
        row.name.trim()
    } else {
        row.external.trim()
    };
    let key = format!(
        "{:x?}",
        Sha256::digest(serde_json::to_vec(&(row.source.trim(), origin)).map_err(|_| DB)?)
            .as_slice()
    );
    let id = Uuid::new_v4();
    {
        let db = journal(ctx)?;
        let exists = db
            .query_row(
                "SELECT 1 FROM profiles WHERE name=?1 COLLATE NOCASE AND deleted_at IS NULL",
                [row.name.trim()],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| DB)?;
        if exists.is_some() {
            return Err("duplicate");
        }
        // Reserve identity before creating any files. A crash after creation cannot replay the row.
        db.execute("DELETE FROM migration_origins WHERE source_key=?1 AND NOT EXISTS (SELECT 1 FROM profiles WHERE id=migration_origins.profile_id)",[&key]).map_err(|_|DB)?;
        if db
            .execute(
                "INSERT OR IGNORE INTO migration_origins VALUES(?1,?2)",
                (&key, id.to_string()),
            )
            .map_err(|_| DB)?
            == 0
        {
            return Err("duplicate");
        }
    }
    let group_id = if row.group.is_empty() {
        None
    } else {
        let groups = svc.list_groups().map_err(code)?;
        let mut matching = groups.iter().filter(|g| g.group.name == row.group);
        let group = matching.next();
        if matching.next().is_some() {
            return Err("ambiguous");
        }
        Some(match group {
            Some(g) => g.group.id,
            None => {
                svc.upsert_group(UpsertGroupRequest {
                    id: None,
                    name: row.group,
                    color: None,
                    sort_order: None,
                })
                .map_err(code)?
                .id
            }
        })
    };
    let mut tag_ids = vec![];
    for name in row.tags {
        let tag = match svc
            .list_tags()
            .map_err(code)?
            .into_iter()
            .find(|t| t.tag.name == name)
        {
            Some(t) => t.tag.id,
            None => {
                svc.upsert_tag(UpsertTagRequest {
                    id: None,
                    name,
                    color: None,
                })
                .map_err(code)?
                .id
            }
        };
        if !tag_ids.contains(&tag) {
            tag_ids.push(tag)
        }
    }
    let req: CreateProfileRequest = serde_json::from_value(serde_json::json!({
        "name":row.name,
        "group_id":group_id,
        "tag_ids":tag_ids,
        "engine_kind":row.engine,
        "notes":row.notes,
        "startup_urls":row.urls,
        "proxy_id":row.proxy
    }))
    .map_err(|_| "invalid_row")?;
    svc.create_with_id(req, id).map_err(code)?;
    Ok(())
}
