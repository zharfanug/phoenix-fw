//! What people do in the VPN portal. It has a port and sessions of its own, so
//! a login there opens nothing here, and the other way around.

use super::*;
use crate::devices::{self, Device};

/// Marks requests that came in through the portal.
#[derive(Clone)]
pub struct InPortal;

pub fn router<A: Apply + Send + 'static>(app: Arc<App<A>>) -> Router {
    let api = Router::new()
        .route("/login", post(login::<A>))
        .route("/logout", post(logout::<A>))
        .route("/me", get(me::<A>))
        .route("/me/mfa", post(new_mfa::<A>).put(confirm_mfa::<A>).delete(stop_mfa::<A>))
        .route("/me/password", put(own_password::<A>))
        .route("/devices", get(own_devices::<A>).post(add_device::<A>))
        .route("/devices/{id}", delete(delete_own_device::<A>))
        .layer(DefaultBodyLimit::max(16 << 10))
        .layer(axum::middleware::from_fn_with_state(app.clone(), only_on_active::<A>))
        .layer(Extension(InPortal))
        .layer(axum::middleware::map_response(|mut r: Response| async {
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }))
        .with_state(app);
    Router::new().nest("/api/v1", api)
}

fn with_state(c: &Config, all: Vec<Device>) -> Vec<Value> {
    all.into_iter()
        .map(|d| {
            let works = devices::works(c, &d);
            let mut v = json!(d);
            v["works"] = json!(works);
            v
        })
        .collect()
}

async fn own_devices<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    blocking(&app, move |app| {
        let c = lock(&app.store).running()?;
        let mut a = lock(&app.accounts);
        let key = wireguard::public_key(&a.vpn_key()?).map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let mine = a.devices()?.into_iter().filter(|d| d.owner == admin.account.name).collect();
        let tunnel = c.tunnels.iter().find(|t| Some(&t.name) == c.portal.tunnel.as_ref());
        let port = tunnel.map(|t| t.port);
        let endpoint = c.portal.endpoint.as_ref().map(|e| format!("{}:{}", e.host, e.port.or(port).unwrap_or(wireguard::DEFAULT_PORT)));
        ok(json!({
            "devices": with_state(&c, mine), "max": c.portal.max_devices, "public_key": key, "endpoint": endpoint,
            "mtu": tunnel.and_then(|t| t.mtu), "networks": c.portal.networks, "dns": c.portal.dns
        }))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDevice {
    name: String,
    public_key: PublicKey,
}

async fn add_device<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<NewDevice>) -> Reply {
    let Json(n) = body?;
    blocking(&app, move |app| {
        let name = n.name.trim().to_string();
        devices::check_name(&name).map_err(refused)?;
        admin.audit(app, "add VPN device", &name)?;
        let mut store = lock(&app.store);
        let c = store.running()?;
        let mut a = lock(&app.accounts);
        let all = a.devices()?;
        let mine: Vec<_> = all.iter().filter(|d| d.owner == admin.account.name).collect();
        if mine.len() >= usize::from(c.portal.max_devices) {
            return Err(refused(format!("you can have {} devices, remove one first", c.portal.max_devices)));
        }
        if mine.iter().any(|d| d.name.eq_ignore_ascii_case(&name)) {
            return Err(refused("you already have a device with this name".into()));
        }
        if all.iter().any(|d| d.public_key == n.public_key) || c.peers.iter().any(|p| p.public_key == n.public_key) {
            return Err(refused("another device has this key".into()));
        }
        let d = Device {
            id: accounts::random_text().chars().take(16).collect(),
            owner: admin.account.name.clone(),
            name,
            public_key: n.public_key,
            address: devices::free_address(&c, &all).map_err(refused)?,
            created: now(),
            blocked: false,
        };
        a.add_device(&d)?;
        store.system().set_secrets(a.secrets()?);
        ok(d)
    })
    .await
}

fn remove<A: Apply>(app: &App<A>, admin: &Admin, id: &str, any: bool) -> Reply {
    let found = lock(&app.accounts).devices()?.into_iter().find(|d| d.id == id && (any || d.owner == admin.account.name));
    let d = found.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "there is no such device"))?;
    admin.audit(app, "remove VPN device", &format!("{} of {}", d.name, d.owner))?;
    let mut store = lock(&app.store);
    let mut a = lock(&app.accounts);
    a.delete_device(id)?;
    store.system().set_secrets(a.secrets()?);
    ok(json!({}))
}

async fn delete_own_device<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(id): Path<String>) -> Reply {
    blocking(&app, move |app| remove(app, &admin, &id, false)).await
}

/// For administrators: the devices of everyone.
pub(super) async fn all_devices<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let c = lock(&app.store).running()?;
        let all = lock(&app.accounts).devices()?;
        ok(with_state(&c, all))
    })
    .await
}

pub(super) async fn delete_device<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(id): Path<String>) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| remove(app, &admin, &id, true)).await
}
