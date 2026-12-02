#![forbid(unsafe_code)]

use super::legacy::{Invocation, parse_invocation};
use super::*;

#[test]
fn cli_path_selection_and_rejection() {
    assert_eq!(
        parse_invocation("shaar-client", ["client".into()]),
        Ok(Invocation::Auto)
    );
    assert_eq!(
        parse_invocation(
            "shaar-client",
            ["client".into(), "--config".into(), "x.ktav".into()]
        ),
        Ok(Invocation::Config(PathBuf::from("x.ktav")))
    );
    assert_eq!(
        parse_invocation("shaar-client", ["client".into(), "abc".into()]),
        Ok(Invocation::FirstRun {
            server: Some("abc".to_owned()),
            server_address: None
        })
    );
    assert!(parse_invocation("shaar-client", ["client".into(), "--config".into()]).is_err());
    assert!(parse_invocation("shaar-client", ["client".into(), "-x".into()]).is_err());
    assert!(
        parse_invocation(
            "shaar-client",
            ["client".into(), "a".into(), "b".into(), "c".into()]
        )
        .is_err()
    );
    assert!(
        parse_invocation(
            "shaar-client",
            [
                "client".into(),
                "--config".into(),
                "x.ktav".into(),
                "extra".into()
            ]
        )
        .is_err()
    );
}
