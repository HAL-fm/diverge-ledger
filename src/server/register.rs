//! `POST /register`: the arguments, once, and the grants the program holds.

use std::sync::Arc;

use axum::Json;
use axum::extract::State as Shared;
use axum::http::StatusCode;
use diverge_sdk::container_proxy::inside::register::request::Request;
use diverge_sdk::container_proxy::inside::register::response::Response;
use diverge_sdk::shared::permission::Grant;
use serde_json::{Value, json};

use super::State;
use super::arguments::Arguments;
use super::store;

/// The grants, decoded as the SDK decodes them: one that does not decode
/// would have the registration refused by the proxy, so it is refused here.
pub fn grants(arguments: &Arguments) -> Result<Vec<Grant>, String> {
    arguments
        .permissions()
        .into_iter()
        .map(|g| serde_json::from_value(g).map_err(|e| e.to_string()))
        .collect()
}

/// Arguments that are not [`Arguments`] or fail its checks are `400`,
/// naming the member; a folder that cannot be made or a key that cannot be
/// read is `400` too, since it is the start error a person must read; a
/// second registration is `409 {"kind":"registered"}`; otherwise `200` with
/// the permissions. The daemon is not reached here: nothing it asks is
/// served before this answer.
pub async fn register(
    Shared(state): Shared<Arc<State>>,
    Json(request): Json<Request>,
) -> Result<(StatusCode, Json<Response>), (StatusCode, Json<Value>)> {
    let refuse = |status: StatusCode, kind: &str, error: String| {
        (status, Json(json!({"kind": kind, "error": error})))
    };
    if state.registered().is_some() {
        return Err(refuse(
            StatusCode::CONFLICT,
            "registered",
            "the tool is registered, and it never changes".into(),
        ));
    }
    let arguments = Arguments::parse(request.arguments)
        .map_err(|e| refuse(StatusCode::BAD_REQUEST, "arguments", e))?;
    let permissions = grants(&arguments)
        .map_err(|e| refuse(StatusCode::INTERNAL_SERVER_ERROR, "permissions", e))?;
    store::prepare(&arguments).map_err(|e| refuse(StatusCode::BAD_REQUEST, "directory", e))?;
    if !state.register(arguments) {
        return Err(refuse(
            StatusCode::CONFLICT,
            "registered",
            "the tool is registered, and it never changes".into(),
        ));
    }
    Ok((
        StatusCode::OK,
        Json(Response {
            dependencies: Vec::new(),
            permissions,
        }),
    ))
}
