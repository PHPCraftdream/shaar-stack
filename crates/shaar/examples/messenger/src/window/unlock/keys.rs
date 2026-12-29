//! Export and import of the keys from the open window. As a change of the password, their
//! messages are not commands of the typed bridge: `vault:keys_export` or `vault:keys_import`,
//! then the number of the request and the password, a newline between them.

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::runtime::{ImportReport, KeysError, KeysSender};

/// What a request to export starts with.
pub const EXPORT: &str = "vault:keys_export\n";
/// What a request to import starts with.
pub const IMPORT: &str = "vault:keys_import\n";

/// Whether `message` asks for an export or an import.
pub fn is_request(message: &str) -> bool {
    message.starts_with(EXPORT) || message.starts_with(IMPORT)
}

/// What one message asks for.
struct Request<'a> {
    import: bool,
    id: u32,
    password: &'a str,
}

fn parse(message: &str) -> Option<Request<'_>> {
    let (import, rest) = match message.strip_prefix(EXPORT) {
        Some(rest) => (false, rest),
        None => (true, message.strip_prefix(IMPORT)?),
    };
    let (id, password) = rest.split_once('\n')?;
    Some(Request {
        import,
        id: id.parse().ok()?,
        password,
    })
}

/// The number of the request that `message` makes.
pub fn request_id(message: &str) -> Option<u32> {
    parse(message).map(|request| request.id)
}

/// What the page is told of one request; it carries nothing of the user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Answer {
    pub request: u32,
    /// An export counts nothing.
    pub outcome: Result<ImportReport, KeysError>,
}

impl Answer {
    /// The script that hands the answer to the page.
    pub fn script(self) -> String {
        let (error, report) = match self.outcome {
            Ok(report) => ("", report),
            Err(error) => {
                let code = match error {
                    KeysError::Cancelled => "cancelled",
                    KeysError::Busy => "busy",
                    KeysError::EmptyPassword => "empty",
                    KeysError::WrongOrDamaged => "wrong",
                    KeysError::Newer => "newer",
                    KeysError::TooLarge => "too_large",
                    KeysError::Limit => "limit",
                    KeysError::Unavailable => "unavailable",
                    KeysError::AcceptancePending => "acceptance_pending",
                    KeysError::SaveUnconfirmed => "save_unconfirmed",
                    KeysError::SaveUnknown => "save_unknown",
                    KeysError::Failed => "failed",
                };
                (code, ImportReport::default())
            }
        };
        let ImportReport {
            addresses,
            contacts,
            skipped,
        } = report;
        let request = self.request;
        format!(
            r#"window.shaarVault&&window.shaarVault.receive({{"screen":"keys","error":"{error}","request":{request},"addresses":{addresses},"contacts":{contacts},"skipped":{skipped}}})"#
        )
    }
}

/// Answers the keys requests of the open window, one at a time, until `requests` closes or
/// the page cannot be told. The password is wiped with its message and its copy.
///
/// cancel-safe: NO: an export or import goes on, but its answer is lost.
pub async fn serve(
    keys: KeysSender,
    mut requests: mpsc::Receiver<Zeroizing<String>>,
    mut send: impl FnMut(Answer) -> bool,
) {
    while let Some(message) = requests.recv().await {
        // Without a number there is nobody to answer.
        let Some(Request {
            import,
            id,
            password,
        }) = parse(&message)
        else {
            continue;
        };
        let more_lines = password.contains('\n');
        let password = Zeroizing::new(password.to_owned());
        drop(message);
        let outcome = if more_lines {
            Err(KeysError::Failed)
        } else if import {
            keys.import(password).await
        } else {
            keys.export(password)
                .await
                .map(|()| ImportReport::default())
        };
        let answer = Answer {
            request: id,
            outcome,
        };
        if !send(answer) {
            return;
        }
    }
}
