use super::*;

/// A store with one entry, or one that does not work.
struct Fixed(Result<Option<&'static str>, ()>);

impl Vault for Fixed {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>> {
        assert_eq!((service, account), ("nasctl", "ops"));
        match self.0 {
            Ok(p) => Ok(p.map(Secret::new)),
            Err(()) => Err(Error::failed("credential store: none")),
        }
    }
    fn set(&self, _: &str, _: &str, _: &Secret) -> Result<()> {
        panic!("nothing is stored here")
    }
    fn delete(&self, _: &str, _: &str) -> Result<bool> {
        panic!("nothing is deleted here")
    }
}

fn provider(
    source: Source,
    command: &[&str],
    vault: Result<Option<&'static str>, ()>,
    env: Option<&str>,
) -> SystemCredentials {
    let auth = Auth {
        source,
        password_command: command.iter().map(|s| s.to_string()).collect(),
        ..Auth::default()
    };
    let environment = Environment {
        username: None,
        password: env.map(Secret::new),
    };
    SystemCredentials::with(&auth, true, environment, Arc::new(Fixed(vault)))
}

const ECHO: &[&str] = if cfg!(windows) {
    &["cmd", "/C", "echo from-command"]
} else {
    &["echo", "from-command"]
};

#[test]
fn the_first_source_that_is_set_up_is_used() {
    use Source::*;
    let cases = [
        (
            Auto,
            ECHO,
            Ok(Some("v")),
            Some("e"),
            "from-command",
            "command",
        ),
        (Auto, &[], Ok(Some("v")), Some("e"), "v", "keyring"),
        (Auto, &[], Ok(None), Some("e"), "e", "environment"),
        (Auto, &[], Err(()), Some("e"), "e", "environment"),
        (Env, ECHO, Ok(Some("v")), Some("e"), "e", "environment"),
        (Keyring, ECHO, Ok(Some("v")), Some("e"), "v", "keyring"),
        (
            Command,
            ECHO,
            Ok(Some("v")),
            Some("e"),
            "from-command",
            "command",
        ),
    ];
    for (source, command, vault, env, value, from) in cases {
        let found = provider(source, command, vault, env)
            .password("ops")
            .unwrap();
        assert_eq!((found.value.expose(), found.source), (value, from));
    }
}

#[test]
fn a_missing_password_is_exit_status_3() {
    for source in [Source::Auto, Source::Env, Source::Keyring, Source::Prompt] {
        let e = provider(source, &[], Ok(None), None)
            .password("ops")
            .unwrap_err();
        match &e {
            Error::NeedInput { missing, .. } => assert_eq!(missing, &["password"]),
            e => panic!("{source:?}: {e}"),
        }
    }
    let e = provider(Source::Keyring, &[], Err(()), Some("e")).password("ops");
    assert_eq!(
        e.unwrap_err().exit_code(),
        1,
        "a broken store is not an empty one"
    );
}

#[test]
fn a_failing_command_is_not_replaced_by_another_source() {
    let p = provider(
        Source::Auto,
        &["nasctl-no-such-program"],
        Ok(Some("old")),
        Some("old"),
    );
    assert!(p.password("ops").is_err());
}

#[test]
fn the_account_comes_from_the_environment_first() {
    let account = |env: Option<&str>, config: &str| {
        let auth = Auth {
            username: config.into(),
            ..Auth::default()
        };
        let environment = Environment {
            username: env.map(String::from),
            password: None,
        };
        SystemCredentials::with(&auth, true, environment, Arc::new(Fixed(Ok(None)))).account()
    };
    assert_eq!(account(Some("a"), "b").unwrap(), "a");
    assert_eq!(account(None, "b").unwrap(), "b");
    assert_eq!(account(None, "").unwrap_err().exit_code(), 3);
}

#[test]
fn a_missing_code_is_exit_status_3() {
    let e = provider(Source::Auto, &[], Ok(None), None)
        .otp()
        .unwrap_err();
    assert_eq!(e.exit_code(), 3);
}
