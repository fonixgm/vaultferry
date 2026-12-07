use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("this file is encrypted; a password is required")]
    PasswordRequired,

    #[error("wrong password or key file, or the file is corrupted")]
    WrongCredentials,

    #[error("invalid {format} data: {message}")]
    InvalidInput {
        format: &'static str,
        message: String,
    },

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("could not detect the input format; pass --from explicitly")]
    UnknownFormat,

    #[error("could not write {format} data: {message}")]
    Output {
        format: &'static str,
        message: String,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl Error {
    pub(crate) fn invalid(format: &'static str, message: impl Into<String>) -> Self {
        Self::InvalidInput {
            format,
            message: message.into(),
        }
    }

    pub(crate) fn output(format: &'static str, message: impl Into<String>) -> Self {
        Self::Output {
            format,
            message: message.into(),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
