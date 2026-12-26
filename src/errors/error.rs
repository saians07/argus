use serde::Deserialize;
use std::{borrow::Cow, io};
use thiserror::Error;

#[derive(Deserialize, Error, Debug)]
pub enum ArgusErr {
    #[error("Operation failed: {operation}")]
    #[serde(skip)]
    Operation {
        operation: Cow<'static, str>,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    #[error("Authentication is required or the provided credentials are invalid.")]
    UNAUTHENTICATED, // 401

    #[error("No sufficient privilege to access the resources.")]
    FORBIDDEN, // 403

    #[error("The request is invalid or malformed.")]
    BADREQUEST, // 400

    #[error("The requested resource was not found.")]
    NOTFOUND,

    #[error("Too many attempts. Try again later.")]
    TOOMANYREQUESTS, // 429

    #[error("The service is temporarily overloaded. Try again later.")]
    UNAVAILABLE, // 503

    #[error("{0}")]
    #[serde(skip)]
    IOError(io::Error),
}

impl ArgusErr {
    pub fn operation<S, E>(operation: S, source: E) -> Self
    where
        S: Into<Cow<'static, str>>,
        E: std::error::Error + Sync + Send + 'static,
    {
        ArgusErr::Operation {
            operation: operation.into(),
            source: Some(Box::new(source)),
        }
    }

    pub fn operation_ori<S: Into<Cow<'static, str>>>(operation: S) -> Self {
        ArgusErr::Operation {
            operation: operation.into(),
            source: None,
        }
    }

    pub fn error_code(&self) -> i32 {
        match self {
            ArgusErr::FORBIDDEN => 403,
            ArgusErr::UNAUTHENTICATED => 401,
            ArgusErr::BADREQUEST => 400,
            ArgusErr::NOTFOUND => 404,
            ArgusErr::TOOMANYREQUESTS => 429,
            ArgusErr::UNAVAILABLE => 503,
            ArgusErr::Operation {
                operation: _,
                source: _,
            } => 501,
            _ => 500,
        }
    }
}

impl From<io::Error> for ArgusErr {
    fn from(err: io::Error) -> Self {
        ArgusErr::IOError(err)
    }
}
