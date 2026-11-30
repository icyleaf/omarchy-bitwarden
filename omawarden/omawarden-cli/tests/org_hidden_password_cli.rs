#![cfg(target_os = "linux")]

use omawarden_engine::crypto::{derive_master_key, KdfType, SymmetricCryptoKey};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const HIDDEN_PASSWORD: &str = "s3cr3t-hidden";
const HIDDEN_TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const HIDDEN_HISTORY_PASSWORD: &str = "old-s3cr3t";
const HIDDEN_FIELD_VALUE: &str = "hidden-field-value";
const VISIBLE_FIELD_VALUE: &str = "visible-value";
const PERSONAL_PASSWORD: &str = "personal-pw";
const PERSONAL_TOTP_SEED: &str = "GEZDGNBVGY3TQOJQ";

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ipc(socket: &Path, request: Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(s) => break s,
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    || e.kind() == std::io::ErrorKind::NotFound =>
            {
                assert!(
                    Instant::now() < deadline,
                    "daemon socket not ready after 5s"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    writeln!(stream, "{request}").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

struct TestEnv {
    temp: tempfile::TempDir,
}

impl TestEnv {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let keyring = dir.join("secret-tool");
        fs::write(
            &keyring,
            "#!/bin/sh\ncase \"$*\" in\nlookup*'kind access_token'*) echo fixture-token;;\n*) exit 1;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(&keyring, fs::Permissions::from_mode(0o700)).unwrap();

        // Clipboard stub so `copy` reaches field resolution instead of failing early.
        let wl_copy = dir.join("wl-copy");
        fs::write(
            &wl_copy,
            "#!/bin/sh\nif [ \"${1:-}\" = --clear ]; then exec rm -f \"$XDG_RUNTIME_DIR/selection\"; fi\nexec cat > \"$XDG_RUNTIME_DIR/selection\"\n",
        )
        .unwrap();
        fs::set_permissions(&wl_copy, fs::Permissions::from_mode(0o700)).unwrap();

        let api = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_url = format!("http://{}", api.local_addr().unwrap());
        drop(api);

        let email = "user@fixture.invalid";
        let master =
            derive_master_key(email, "fixture", KdfType::Pbkdf2Sha256, 100_000, None, None)
                .unwrap();
        let user_key = SymmetricCryptoKey::from_raw_bytes(&[42u8; 64]).unwrap();
        let wrap = SymmetricCryptoKey::from_master_key(master.as_slice())
            .encrypt(&[42u8; 64])
            .unwrap();

        let org_key = SymmetricCryptoKey::from_raw_bytes(&[77u8; 64]).unwrap();
        let enc_org_key = user_key.encrypt(&[77u8; 64]).unwrap();

        let enc = |key: &SymmetricCryptoKey, value: &str| key.encrypt_string(value).unwrap();

        let cache = dir.join("data.json");
        let data = json!({
            "user_id": "user-id-123",
            "user_email": email,
            "server_url": server_url,
            "credential_id": "11111111111111111111111111111111",
            "enc_user_key": wrap,
            "kdf": 0,
            "kdf_iterations": 100_000,
            "folders": [],
            "organizations": [
                {
                    "id": "org-1",
                    "name": "Acme Corp",
                    "key": enc_org_key,
                    "type": 2,
                    "enabled": true
                }
            ],
            "collections": [
                {
                    "id": "col-hidden",
                    "organizationId": "org-1",
                    "name": enc(&org_key, "Shared Secrets"),
                    "readOnly": false,
                    "hidePasswords": true,
                    "manage": false
                }
            ],
            "ciphers": [
                {
                    "id": "org-cipher-1",
                    "organizationId": "org-1",
                    "folderId": null,
                    "type": 1,
                    "name": enc(&org_key, "Shared Prod DB"),
                    "notes": null,
                    "favorite": false,
                    "edit": true,
                    "viewPassword": false,
                    "permissions": { "delete": true, "restore": true },
                    "collectionIds": ["col-hidden"],
                    "login": {
                        "username": enc(&org_key, "hidden_user"),
                        "password": enc(&org_key, HIDDEN_PASSWORD),
                        "totp": enc(&org_key, HIDDEN_TOTP_SEED),
                        "uris": []
                    },
                    "fields": [
                        { "name": enc(&org_key, "api_key"), "value": enc(&org_key, HIDDEN_FIELD_VALUE), "type": 1 },
                        { "name": enc(&org_key, "visible_field"), "value": enc(&org_key, VISIBLE_FIELD_VALUE), "type": 0 }
                    ],
                    "passwordHistory": [
                        { "password": enc(&org_key, HIDDEN_HISTORY_PASSWORD), "lastUsedDate": "2025-01-01T00:00:00Z" }
                    ],
                    "revisionDate": "2026-01-01T00:00:00Z"
                },
                {
                    "id": "personal-1",
                    "organizationId": null,
                    "folderId": null,
                    "type": 1,
                    "name": enc(&user_key, "Personal Login"),
                    "notes": null,
                    "favorite": false,
                    "collectionIds": [],
                    "login": {
                        "username": enc(&user_key, "me"),
                        "password": enc(&user_key, PERSONAL_PASSWORD),
                        "totp": enc(&user_key, PERSONAL_TOTP_SEED),
                        "uris": []
                    },
                    "fields": [],
                    "revisionDate": "2026-01-01T00:00:00Z"
                }
            ]
        });
        fs::write(&cache, data.to_string()).unwrap();

        Self { temp }
    }

    fn path_env(&self) -> String {
        format!(
            "{}:{}",
            self.temp.path().display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    fn spawn_and_unlock_daemon(&self) -> Daemon {
        let dir = self.temp.path();
        let child = Command::new(env!("CARGO_BIN_EXE_omawarden"))
            .arg("daemon")
            .env("XDG_DATA_HOME", dir)
            .env("XDG_RUNTIME_DIR", dir)
            .env("XDG_CONFIG_HOME", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .env("PATH", self.path_env())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let daemon = Daemon(child);

        let unlock = ipc(
            &dir.join("omawarden.sock"),
            json!({ "action": "unlock", "password": "fixture" }),
        );
        assert_eq!(unlock["ok"], true, "unlock failed: {unlock}");
        daemon
    }

    fn run_cli(&self, args: &[&str]) -> std::process::Output {
        let dir = self.temp.path();
        Command::new(env!("CARGO_BIN_EXE_omawarden"))
            .args(args)
            .env("XDG_DATA_HOME", dir)
            .env("XDG_RUNTIME_DIR", dir)
            .env("XDG_CONFIG_HOME", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .env("OMA_CLIPBOARD_PROVIDER", "wayland")
            .env("WAYLAND_DISPLAY", "fixture-wayland")
            .env("PATH", self.path_env())
            .output()
            .unwrap()
    }
}

fn stdout_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn assert_withholds_secrets(label: &str, text: &str) {
    for secret in [
        HIDDEN_PASSWORD,
        HIDDEN_TOTP_SEED,
        HIDDEN_HISTORY_PASSWORD,
        HIDDEN_FIELD_VALUE,
    ] {
        assert!(
            !text.contains(secret),
            "{label} leaked hidden secret '{secret}': {text}"
        );
    }
}

#[test]
fn hidden_passwords_are_withheld_from_every_read_surface() {
    let env = TestEnv::new();
    let _daemon = env.spawn_and_unlock_daemon();
    let socket = env.temp.path().join("omawarden.sock");

    // 1. `vault get --json` must not carry hidden password material.
    let get = env.run_cli(&["vault", "get", "org-cipher-1", "--json"]);
    assert!(
        get.status.success(),
        "vault get failed: {}",
        stdout_of(&get)
    );
    let get_stdout = stdout_of(&get);
    assert_withholds_secrets("vault get --json", &get_stdout);
    let body: Value = serde_json::from_str(&get_stdout).unwrap();
    let item = &body["item"];
    assert_eq!(item["view_password"], false);
    assert_eq!(item["login"]["password"], Value::Null);
    assert_eq!(item["login"]["totp"], Value::Null);
    assert_eq!(item["login"]["password_history"], json!([]));
    assert_eq!(item["login"]["username"], "hidden_user");
    assert_eq!(item["fields"][0]["value"], json!(""));
    assert_eq!(item["fields"][1]["value"], VISIBLE_FIELD_VALUE);

    // 2. Field selectors must fail closed with a permission error.
    for selector in ["password", "totp", "custom.api_key"] {
        let out = env.run_cli(&["vault", "get", "org-cipher-1", "-f", selector, "--json"]);
        let text = stdout_of(&out);
        assert!(
            !out.status.success(),
            "vault get -f {selector} must fail closed: {text}"
        );
        assert_withholds_secrets(&format!("vault get -f {selector}"), &text);
        let error = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default();
        assert!(
            error.to_lowercase().contains("hidden"),
            "expected a hidden-password permission error for '{selector}', got: {text}"
        );
    }

    // 3. Clipboard copy must refuse and never place the secret on the clipboard.
    let copy = env.run_cli(&["copy", "org-cipher-1", "--password", "--json"]);
    let copy_stdout = stdout_of(&copy);
    assert!(
        !copy.status.success(),
        "copy must fail closed: {copy_stdout}"
    );
    assert_withholds_secrets("copy --password output", &copy_stdout);
    let selection = env.temp.path().join("selection");
    let selection_text = fs::read_to_string(&selection).unwrap_or_default();
    assert!(
        !selection_text.contains(HIDDEN_PASSWORD),
        "hidden password reached the clipboard"
    );

    // 4. Vault listing (the Overlay data source) must not carry hidden material.
    let list = env.run_cli(&["vault", "list"]);
    assert!(
        list.status.success(),
        "vault list failed: {}",
        stdout_of(&list)
    );
    let list_stdout = stdout_of(&list);
    assert_withholds_secrets("vault list", &list_stdout);
    assert!(list_stdout.contains("Shared Prod DB"));

    // 5. Daemon `get_item` (Overlay / totp / attachment entry point) must not carry it either.
    let get_item = ipc(
        &socket,
        json!({ "action": "get_item", "query": "org-cipher-1" }),
    );
    assert_eq!(get_item["ok"], true, "get_item failed: {get_item}");
    assert_withholds_secrets("get_item", &get_item.to_string());

    // 6. Hidden custom-field values must not be a search oracle.
    let search = env.run_cli(&["vault", "search", HIDDEN_FIELD_VALUE]);
    let search_stdout = stdout_of(&search);
    assert_withholds_secrets("vault search", &search_stdout);
    assert_eq!(
        serde_json::from_str::<Value>(&search_stdout).unwrap(),
        json!([]),
        "hidden field values must not be searchable"
    );

    // 7. Personal ciphers keep their passwords: the policy is Organization-scoped.
    let personal = env.run_cli(&["vault", "get", "personal-1", "--json"]);
    assert!(personal.status.success());
    let personal_body: Value = serde_json::from_str(&stdout_of(&personal)).unwrap();
    assert_eq!(
        personal_body["item"]["login"]["password"],
        PERSONAL_PASSWORD
    );
    let personal_field = env.run_cli(&["vault", "get", "personal-1", "-f", "password", "--json"]);
    assert!(personal_field.status.success());

    // 8. `totp` must report the permission error, not a missing/malformed seed.
    for args in [
        vec!["totp", "org-cipher-1"],
        vec!["totp", "org-cipher-1", "--copy"],
    ] {
        let totp = env.run_cli(&args);
        let totp_stdout = stdout_of(&totp);
        assert!(
            !totp.status.success(),
            "{} must fail closed: {totp_stdout}",
            args.join(" ")
        );
        assert_withholds_secrets(&args.join(" "), &totp_stdout);
        let error = serde_json::from_str::<Value>(&totp_stdout)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default();
        assert!(
            error.to_lowercase().contains("hidden"),
            "expected a hidden-password permission error from '{args:?}', got: {totp_stdout}"
        );
    }

    // 9. The daemon `totp` action (used by `totp --stdin` queries) answers the same way.
    let daemon_totp = ipc(
        &socket,
        json!({ "action": "totp", "query": "org-cipher-1" }),
    );
    assert_eq!(daemon_totp["ok"], false, "unexpected: {daemon_totp}");
    assert!(
        daemon_totp["error"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .contains("hidden"),
        "expected a hidden-password permission error, got: {daemon_totp}"
    );

    // 10. Personal ciphers keep generating TOTP codes.
    let personal_totp = env.run_cli(&["totp", "personal-1"]);
    assert!(
        personal_totp.status.success(),
        "personal totp failed: {}",
        stdout_of(&personal_totp)
    );
    let personal_totp_body: Value = serde_json::from_str(&stdout_of(&personal_totp)).unwrap();
    assert_eq!(personal_totp_body["ok"], true);
    assert_eq!(personal_totp_body["code"].as_str().unwrap().len(), 6);
}
