//! Restricted Wayland access. The compositor socket gives any client the
//! privileged protocols the compositor exposes (screen capture, virtual
//! keyboard, clipboard): the sandbox gets instead a socket opened through
//! `wp_security_context_v1`, on which the compositor removes them.

use crate::config::Result;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::Path;
use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::{delegate_noop, Connection, Dispatch, QueueHandle};
use wayland_protocols::wp::security_context::v1::client::{
    wp_security_context_manager_v1::WpSecurityContextManagerV1,
    wp_security_context_v1::WpSecurityContextV1,
};

struct State;

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as wayland_client::Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
delegate_noop!(State: WpSecurityContextManagerV1);
delegate_noop!(State: WpSecurityContextV1);

/// Opens `path` as a restricted Wayland socket for the sandbox `name`. The
/// compositor accepts clients on it as long as the returned descriptor stays
/// open: keep it until the sandbox exits.
pub fn restricted_socket(path: &Path, name: &str) -> Result<OwnedFd> {
    let fail = |e: &dyn std::fmt::Display| format!("desktop.wayland: {e}");
    let conn = Connection::connect_to_env().map_err(|e| fail(&e))?;
    let (globals, mut queue) = registry_queue_init::<State>(&conn).map_err(|e| fail(&e))?;
    let qh = queue.handle();
    let manager: WpSecurityContextManagerV1 = globals.bind(&qh, 1..=1, ()).map_err(|_| {
        "desktop.wayland: the compositor does not offer wp_security_context_v1; without it \
         the sandbox would control the desktop (use desktop.x11)"
            .to_string()
    })?;
    let listener = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (hangup, keep) = std::io::pipe().map_err(|e| fail(&e))?;
    let context = manager.create_listener(listener.as_fd(), hangup.as_fd(), &qh, ());
    context.set_sandbox_engine("donjon".into());
    context.set_app_id(format!("donjon.{name}"));
    context.set_instance_id(std::process::id().to_string());
    context.commit();
    queue.roundtrip(&mut State).map_err(|e| fail(&e))?;
    Ok(keep.into())
}
