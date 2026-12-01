#![forbid(unsafe_code)]

use super::*;

#[test]
fn cli_path_selection_and_rejection() {
    assert_eq!(parse_invocation(["client".into()]), Ok(Invocation::Auto));
    assert_eq!(
        parse_invocation(["client".into(), "--config".into(), "x.ktav".into()]),
        Ok(Invocation::Config(PathBuf::from("x.ktav")))
    );
    assert_eq!(
        parse_invocation(["client".into(), "abc".into()]),
        Ok(Invocation::FirstRun {
            server: Some("abc".to_owned()),
            server_address: None
        })
    );
    assert!(parse_invocation(["client".into(), "--config".into()]).is_err());
    assert!(parse_invocation(["client".into(), "-x".into()]).is_err());
    assert!(parse_invocation(["client".into(), "a".into(), "b".into(), "c".into()]).is_err());
    assert!(
        parse_invocation([
            "client".into(),
            "--config".into(),
            "x.ktav".into(),
            "extra".into()
        ])
        .is_err()
    );
}
