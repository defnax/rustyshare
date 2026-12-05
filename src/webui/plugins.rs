//! Plugins in the web UI (see `plugins.rs`): the list (Settings > Plugins), enabling
//! and disabling, the plugins' pages and their calls to the plugin.

use actix_web::{get, post, web, HttpRequest, HttpResponse, Responder, Result};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::plugins::{manager, RunState};

#[post("/plugins")]
pub async fn list() -> Result<impl Responder> {
    let Some(m) = manager() else { return Ok(web::Json(json!({ "retval": false }))) };
    let plugins: Vec<Value> = m
        .plugins
        .iter()
        .map(|p| {
            let log = p.log_lines();
            json!({
                "name": p.manifest.name,
                "description": p.manifest.description,
                "version": p.manifest.version,
                "author": p.manifest.author,
                "page": p.manifest.page,
                "services": p.manifest.services,
                "tunnelServices": p.manifest.tunnel_ids(),
                // enabled now / was enabled when rustyshare started
                "enabled": m.is_enabled(&p.manifest.name),
                "active": p.active,
                "state": p.state(),
                "badge": p.badge(),
                "log": log[log.len().saturating_sub(30)..],
            })
        })
        .collect();
    Ok(web::Json(json!({ "retval": true, "dir": m.dir.display().to_string(), "plugins": plugins })))
}

#[derive(Deserialize)]
pub struct EnableIn {
    name: String,
    enabled: bool,
}
/// takes effect when rustyshare starts again
#[post("/pluginEnable")]
pub async fn enable(params: web::Json<EnableIn>) -> Result<impl Responder> {
    let Some(m) = manager() else { return Ok(web::Json(json!({ "retval": false }))) };
    if m.get(&params.name).is_none() {
        return Ok(web::Json(json!({ "retval": false, "errorMessage": "no such plugin" })));
    }
    Ok(web::Json(match m.set_enabled(&params.name, params.enabled) {
        Ok(()) => json!({ "retval": true }),
        Err(e) => json!({ "retval": false, "errorMessage": e }),
    }))
}

#[derive(Deserialize)]
pub struct CallIn {
    method: String,
    #[serde(default)]
    params: Value,
}
/// a request of a plugin's page to the plugin; the plugin's reply
#[post("/plugins/{name}/call")]
pub async fn call(path: web::Path<String>, params: web::Json<CallIn>) -> Result<impl Responder> {
    let Some(p) = manager().and_then(|m| m.get(&path)) else {
        return Ok(web::Json(json!({ "retval": false, "errorMessage": "no such plugin" })));
    };
    Ok(web::Json(match p.call(&params.method, params.params.clone()).await {
        Ok(result) => json!({ "retval": true, "result": result }),
        Err(e) => json!({ "retval": false, "errorMessage": e }),
    }))
}

#[derive(Deserialize)]
pub struct EventsIn {
    #[serde(default)]
    after: u64,
}
/// what the plugin sent its page since `after`
#[post("/plugins/{name}/events")]
pub async fn events(path: web::Path<String>, params: web::Json<EventsIn>) -> Result<impl Responder> {
    let Some(p) = manager().and_then(|m| m.get(&path)) else {
        return Ok(web::Json(json!({ "retval": false, "errorMessage": "no such plugin" })));
    };
    let (last, events) = p.events_after(params.after);
    let running = matches!(p.state(), RunState::Running);
    Ok(web::Json(json!({ "retval": true, "last": last, "events": events, "running": running })))
}

/// for the main window: new popups of all plugins and the numbers on their tabs
#[post("/pluginNotices")]
pub async fn notices(params: web::Json<EventsIn>) -> Result<impl Responder> {
    let Some(m) = manager() else { return Ok(web::Json(json!({ "retval": false }))) };
    let (last, notices) = crate::plugins::notices_after(params.after);
    let badges: serde_json::Map<String, Value> = m.plugins.iter().map(|p| (p.manifest.name.clone(), json!(p.badge()))).collect();
    Ok(web::Json(json!({ "retval": true, "last": last, "notices": notices, "badges": badges })))
}

/// the files of a plugin's folder (its page)
#[get("/pluginPage/{name}/{file:.*}")]
pub async fn page(req: HttpRequest, path: web::Path<(String, String)>) -> HttpResponse {
    let (name, file) = path.into_inner();
    let Some(p) = manager().and_then(|m| m.get(&name)) else { return HttpResponse::NotFound().finish() };
    let file = if file.is_empty() { p.manifest.page.clone() } else { file };
    // stay inside the plugin's folder
    let (Ok(dir), Ok(full)) = (p.dir.canonicalize(), p.dir.join(&file).canonicalize()) else {
        return HttpResponse::NotFound().finish();
    };
    if !full.starts_with(&dir) || full.file_name().map(|n| n == "plugin.json").unwrap_or(false) {
        return HttpResponse::NotFound().finish();
    }
    match actix_files::NamedFile::open(full) {
        Ok(f) => f.into_response(&req),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}
