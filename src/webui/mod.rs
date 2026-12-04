use serde::Serialize;

#[cfg(feature = "webui_actix")]
pub mod actix;

pub(self) mod avatar;
pub(self) mod banlist;
pub(self) mod plugins;
pub(self) mod circles;
pub(self) mod wire;
pub(self) mod files;
pub(self) mod forums;
pub(self) mod identity;
pub(self) mod channels;
pub(self) mod chats;
pub(self) mod mail;
pub(self) mod peers;
pub(self) mod posted;
pub(self) mod reputation;
pub(self) mod service_control;
pub(self) mod settings;
pub(self) mod status;

#[derive(Serialize)]
pub struct RetVal<S> {
    retval: S,
}

#[macro_export]
macro_rules! gen_webui_param_type {
    ($name:ident, $($inner:ident: $ty:ty),+) => {
        #[derive(serde::Deserialize)]
        pub struct $name {
            $($inner: $ty,)+
        }
    };
}

#[macro_export]
macro_rules! gen_webui_return_type {
    ($name:ident, $inner:ident, $ty:ty) => {
        #[derive(serde::Serialize)]
        pub struct $name {
            retval: bool,
            $inner: $ty,
        }
    };
}
