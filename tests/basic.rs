use rizzbase::{Error, Rizzbase};
use serde_json::json;
use std::path::PathBuf;

fn temp_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "rizzbase-rust-test-{}-{name}.rizz",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn create_insert_save_reopen() {
    let path = temp_path("basic");
    let mut db = Rizzbase::create(&path, "correct horse", "Notes").unwrap();
    let lobby = db.create_lobby("general").unwrap();
    db.insert(&lobby, "welcome", json!({"message": "hello", "score": 10}))
        .unwrap();
    db.insert(&lobby, "second", json!([1, 2, 3])).unwrap();
    assert!(matches!(
        db.insert(&lobby, "welcome", json!(1)),
        Err(Error::AlreadyExists(_))
    ));
    db.save().unwrap();

    // File is Brainrot text, not plaintext JSON.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("hello"));
    assert!(text.ends_with('\n'));

    let mut db = Rizzbase::open(&path, "correct horse").unwrap();
    assert_eq!(db.project_name(), "Notes");
    let lobbies = db.list_lobbies();
    assert_eq!(lobbies.len(), 1);
    let lobby = lobbies[0].id.clone();
    assert_eq!(db.get(&lobby, "welcome").unwrap().data["message"], "hello");
    assert_eq!(db.list(&lobby).unwrap().len(), 2);

    db.put(&lobby, "welcome", json!({"message": "updated"}))
        .unwrap();
    db.delete(&lobby, "second").unwrap();
    assert!(matches!(db.get(&lobby, "second"), Err(Error::NotFound(_))));
    db.save().unwrap();

    let db = Rizzbase::open(&path, "correct horse").unwrap();
    let lobby = db.list_lobbies()[0].id.clone();
    assert_eq!(db.list(&lobby).unwrap().len(), 1);
    assert_eq!(
        db.get(&lobby, "welcome").unwrap().data["message"],
        "updated"
    );
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn wrong_passphrase_and_tamper_fail() {
    let path = temp_path("auth");
    let mut db = Rizzbase::create(&path, "right", "Secret").unwrap();
    let lobby = db.create_lobby("general").unwrap();
    db.insert(&lobby, "a", json!({"x": 1})).unwrap();
    db.save().unwrap();

    assert!(matches!(
        Rizzbase::open(&path, "wrong"),
        Err(Error::AuthenticationFailed)
    ));

    let text = std::fs::read_to_string(&path).unwrap();
    let mut words: Vec<&str> = text.split_whitespace().collect();
    let last = words.len() - 1;
    words[last] = if words[last] == "rizz" { "bet" } else { "rizz" };
    std::fs::write(&path, words.join(" ") + "\n").unwrap();
    assert!(matches!(
        Rizzbase::open(&path, "right"),
        Err(Error::AuthenticationFailed)
    ));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn validation() {
    assert!(Rizzbase::create("notes.txt", "pass", "Notes").is_err());
    assert!(Rizzbase::create(temp_path("empty"), "", "Notes").is_err());
    let path = temp_path("exists");
    Rizzbase::create(&path, "pass", "Notes").unwrap();
    assert!(matches!(
        Rizzbase::create(&path, "pass", "Notes"),
        Err(Error::AlreadyExists(_))
    ));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn ordering_large_and_missing() {
    let path = temp_path("edge");
    let mut db = Rizzbase::create(&path, "pass", "Edge").unwrap();
    let lobby = db.create_lobby("general").unwrap();
    for id in ["z", "a", "m"] {
        db.insert(&lobby, id, json!({"id": id})).unwrap();
    }
    db.insert(&lobby, "big", json!({"blob": "x".repeat(200_000)}))
        .unwrap();
    assert_eq!(
        db.list(&lobby)
            .unwrap()
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "big", "m", "z"]
    );
    db.save().unwrap();
    let db = Rizzbase::open(&path, "pass").unwrap();
    let lobby = db.list_lobbies()[0].id.clone();
    assert_eq!(
        db.get(&lobby, "big").unwrap().data["blob"]
            .as_str()
            .unwrap()
            .len(),
        200_000
    );
    std::fs::remove_file(&path).unwrap();
    assert!(Rizzbase::open(&path, "pass").is_err());
    // No temp files left beside it.
    let leftovers: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("rizz.tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
}
