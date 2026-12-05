use actix_files::Files;
use actix_web::{
    middleware, post,
    web::{self, Bytes},
    App, HttpResponse, HttpServer, Result,
};
use futures::Stream;
#[allow(unused_imports)]
use log::info;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::model::DataCore;

use super::{avatar, banlist, plugins, channels, circles, wire, chats, files, forums, mail, identity, peers, posted, reputation, service_control, settings, status};

// rsEvents/registerEventsHandler
struct SSEClient<T>(UnboundedReceiver<T>);
impl<T> Stream for SSEClient<T>
where
    T: ToString,
{
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|some| {
            some.map(|m| {
                // FIXME: this should probably be moved to some "compat" place
                let s = String::from("data: ") + &m.to_string() + "\n\n";
                Ok(s.into())
            })
        })
    }
}
/// rustyshare's version (from Cargo.toml), for the web UI: {"version": "0.1.2"}
#[post("/version")]
pub async fn rustyshare_version() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }))
}

#[post("/registerEventsHandler")]
pub async fn rs_events_register_events_handler(state: web::Data<Arc<DataCore>>) -> HttpResponse {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    state.webui_add_client(tx).await;

    let rx = SSEClient(rx);
    HttpResponse::Ok()
        .content_type("text/event-stream")
        .streaming(rx)
}

// #[post("/test")]
// pub async fn test() -> Result<impl Responder> {
//     Ok(web::Json(FormatRadix { format_radix: true }))
// }

pub async fn run_actix(data_core: Arc<DataCore>) {
    match HttpServer::new(move || {
        let data_core = data_core.clone();

        App::new()
            // enable logger
            .wrap(middleware::Logger::default())
            // shared state
            .app_data(web::Data::new(data_core))
            // json config
            // chat messages and mails can carry pictures (RetroShare embeds them as data URLs)
            .app_data(web::JsonConfig::default().limit(8 * 1024 * 1024))
            // rsPeers TODO
            .service(peers::get_entry_points())
            // rsChats (chat rooms, private chat)
            .service(chats::get_entry_points())
            // rsEvents
            .service(web::scope("/rsEvents").service(rs_events_register_events_handler))
            // rsIdentity
            .service(identity::get_entry_points())
            // rsGxsCircles
            .service(
                web::scope("/rsGxsCircles")
                    .service(circles::get_circles_summaries)
                    .service(circles::get_circle_details)
                    .service(circles::create_circle)
                    .service(circles::edit_circle)
                    .service(circles::request_circle_membership)
                    .service(circles::cancel_circle_membership),
            )
            // rsWire
            .service(
                web::scope("/rsWire")
                    .service(wire::get_groups)
                    .service(wire::get_group)
                    .service(wire::create_group)
                    .service(wire::follow)
                    .service(wire::timeline)
                    .service(wire::create_pulse)
                    .service(wire::trends)
                    .service(wire::notifications),
            )
            // rsReputations
            .service(reputation::get_entry_points())
            // rsStatus
            .service(status::get_entry_points())
            // rsGxsForums
            .service(forums::get_entry_points())
            // rsGxsChannels
            .service(channels::get_entry_points())
            // rsPosted (boards)
            .service(posted::get_entry_points())
            // rsMail (mail between friends)
            .service(mail::get_entry_points())
            // file sharing
            .service(files::get_entry_points())
            // rustyshare specific
            // rsConfig (bandwidth limits)
            .service(settings::get_rs_config_entry_points())
            // service permissions
            .service(service_control::get_entry_points())
            .service(
                web::scope("/rustyshare")
                    .service(rustyshare_version)
                    .service(settings::rustyshare_get_settings)
                    .service(settings::rustyshare_set_settings)
                    .service(settings::rustyshare_clear_chat_history)
                    .service(settings::rustyshare_get_net_status)
                    .service(settings::rustyshare_export_profile)
                    // IP filter (ban list)
                    .service(banlist::get_ban_list)
                    .service(banlist::set_ban_list_settings)
                    .service(banlist::ban_list_add)
                    .service(banlist::ban_list_remove)
                    .service(identity::rustyshare_id_avatar)
                    // node avatars
                    .service(avatar::avatars)
                    .service(avatar::node_avatar)
                    .service(avatar::set_own_avatar)
                    // plugins
                    .service(plugins::list)
                    .service(plugins::enable)
                    .service(plugins::call)
                    .service(plugins::events)
                    .service(plugins::notices)
                    .service(plugins::page),
            )
            // // debug
            // .service(test)
            // files server
            .service(
                Files::new("/", concat!(env!("CARGO_MANIFEST_DIR"), "/webui/"))
                    .index_file("index.html"),
            )
    })
    .bind(("127.0.0.1", 9095))
    {
        Ok(s) => s.run().await.unwrap_or_else(|err| {
            log::error!("failed to start actix: {err}");
        }),
        Err(err) => log::error!("failed to bind actix: {err}"),
    }
}
