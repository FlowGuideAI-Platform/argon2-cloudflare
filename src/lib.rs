// File: apps/hasher/src/lib.rs
// Status: NEW (vendored + hardened from glotlabs/argon2-cloudflare)
// Provenance: glotlabs/argon2-cloudflare @ d38b9085375b49fb19ce3a22b716a3e93e761805
// Purpose: Argon2id hashing service for the forgemcp-gateway Worker.
//
// ForgeMCP modifications:
//   • Argon2id params are HARDCODED. Caller-supplied `options` are rejected
//     via `#[serde(deny_unknown_fields)]` on HashRequest.
//   • Verify reads params from the PHC string in the stored hash — callers
//     never pass params on verify.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use worker::{Context, Env, Method, Request, Response};

// OWASP 2024 baseline for Argon2id. Do NOT weaken without security review.
const MEMORY_COST: u32 = 19_456; // 19 MiB
const TIME_COST: u32 = 2;
const PARALLELISM: u32 = 1;

#[worker::event(fetch)]
async fn main(req: Request, _env: Env, _ctx: Context) -> worker::Result<Response> {
    let result = match (req.method(), req.path().as_ref()) {
        (Method::Post, "/hash") => hash_handler(req).await,
        (Method::Post, "/verify") => verify_handler(req).await,
        _ => Err(Error::InvalidRoute),
    };

    match result {
        Ok(body) => Response::ok(body),
        Err(err) => err.to_response(),
    }
}

// ── HASH ────────────────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashRequest {
    pub password: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashResponse {
    pub hash: String,
}

async fn hash_handler(mut req: Request) -> Result<String, Error> {
    let hash_req: HashRequest = req
        .json()
        .await
        .map_err(|err| Error::DecodeBody(err.to_string()))?;

    let password_hash = hash(&hash_req.password)?;

    let hash_response = HashResponse {
        hash: password_hash,
    };
    serde_json::to_string(&hash_response).map_err(|err| Error::EncodeBody(err.to_string()))
}

fn hash(password: &str) -> Result<String, Error> {
    let salt = SaltString::generate(&mut OsRng);

    let params = Params::new(MEMORY_COST, TIME_COST, PARALLELISM, None)
        .map_err(|err| Error::HashOptions(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::default(), params);

    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|password_hash| password_hash.to_string())
        .map_err(|err| Error::Hash(err.to_string()))
}

// ── VERIFY ──────────────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyRequest {
    pub password: String,
    pub hash: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub matches: bool,
}

async fn verify_handler(mut req: Request) -> Result<String, Error> {
    let options: VerifyRequest = req
        .json()
        .await
        .map_err(|err| Error::DecodeBody(err.to_string()))?;

    let matches = verify(&options)?;
    let verify_response = VerifyResponse { matches };
    serde_json::to_string(&verify_response).map_err(|err| Error::EncodeBody(err.to_string()))
}

fn verify(options: &VerifyRequest) -> Result<bool, Error> {
    let password_hash = PasswordHash::new(&options.hash)
        .map_err(|err| Error::InvalidPasswordHash(err.to_string()))?;

    // Argon2::default() reads params from the PHC string during verify.
    let argon2 = Argon2::default();

    match argon2.verify_password(options.password.as_bytes(), &password_hash) {
        Ok(()) => Ok(true),
        Err(err) => match err {
            argon2::password_hash::Error::Password => Ok(false),
            _ => Err(Error::Verify(err.to_string())),
        },
    }
}

// ── ERROR ───────────────────────────────────────────────────────────────────

enum Error {
    InvalidRoute,
    DecodeBody(String),
    EncodeBody(String),
    HashOptions(String),
    Hash(String),
    InvalidPasswordHash(String),
    Verify(String),
}

impl Error {
    fn to_response(&self) -> worker::Result<Response> {
        match self {
            Error::InvalidRoute => Response::error("Route not found", 404),
            Error::DecodeBody(err) => {
                Response::error(format!("Failed to decode request body: {}", err), 400)
            }
            Error::EncodeBody(err) => {
                Response::error(format!("Failed to encode response body: {}", err), 500)
            }
            Error::HashOptions(err) => {
                Response::error(format!("Invalid hash options: {}", err), 400)
            }
            Error::Hash(err) => Response::error(format!("Failed to hash password: {}", err), 500),
            Error::InvalidPasswordHash(err) => {
                Response::error(format!("Invalid password hash: {}", err), 400)
            }
            Error::Verify(err) => {
                Response::error(format!("Failed to verify password: {}", err), 500)
            }
        }
    }
}
