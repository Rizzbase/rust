use rizzbase::{Error, Rizzbase};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = "notes.rizz";
    let passphrase = std::env::var("RIZZBASE_PASSPHRASE")
        .unwrap_or_else(|_| "change me in your own app".to_string());

    let mut db = match Rizzbase::open(path, &passphrase) {
        Ok(db) => db,
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Rizzbase::create(path, &passphrase, "Notes")?
        }
        Err(e) => return Err(Box::new(e)),
    };
    let lobby = match db.list_lobbies().first() {
        Some(lobby) => lobby.id.clone(),
        None => db.create_lobby("general")?,
    };
    db.put(&lobby, "welcome", json!({"message": "hello from Rust"}))?;
    db.save()?;

    for doc in db.list(&lobby)? {
        println!("{}: {}", doc.id, doc.data);
    }
    Ok(())
}
