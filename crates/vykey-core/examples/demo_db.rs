//! Builds a demo database that shows every feature of vykey: several
//! vaults, folders with colours, favourites, logins with 2FA, payment
//! cards, secure notes, and weak, reused, stale passwords and expiring
//! cards for the security report. Every master password is `demo`.
//!
//! ```sh
//! cargo run -p vykey-core --example demo_db               # → testdata/demo.db
//! VYKEY_DB_PATH=testdata/demo.db cargo run -p vykey-desktop
//! VYKEY_DB_PATH=testdata/demo.db cargo run -p vykey-cli
//! ```
//!
//! Card expiry dates and stale passwords are relative to the day the file
//! is built: regenerate it to keep the security report as intended. All
//! data is made up; the card numbers are the networks' public test numbers.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use vykey_core::{Card, EntryInput, EntryKind, Store, Vault};

const PASSWORD: &str = "demo";
const DAY: i64 = 24 * 60 * 60;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("testdata/demo.db"), PathBuf::from);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let store = Store::open(&path)?;
    // (entry id, age in days) of entries to backdate after the store closes.
    let mut aged: Vec<(String, i64)> = Vec::new();

    // ── Personal ──────────────────────────────────────────────────────────
    let personal = Vault::create("Personal", PASSWORD)?;
    store.insert_vault(&personal)?;
    let social = store.create_folder(&personal, "Social", "#4CB8FF")?;
    let shopping = store.create_folder(&personal, "Shopping", "#FFB224")?;
    let finance = store.create_folder(&personal, "Finance", "#3DD68C")?;
    let media = store.create_folder(&personal, "Entertainment", "#FF7AB8")?;
    let gov = store.create_folder(&personal, "Government", "#9C9CA8")?;

    let p = |input: EntryInput| store.create_entry(&personal, &input);

    p(login(
        "Google",
        "alex.demo@gmail.com",
        "Tq7#vRm2!pLx9wZe",
        "https://accounts.google.com",
    )
    .favorite()
    .totp("JBSWY3DPEHPK3PXP", "Google")
    .notes("Recovery codes are in the \"Google recovery codes\" note."))?;
    p(login(
        "GitHub",
        "alexdemo",
        "gH8$wN3qZ!r5Tb2Kd",
        "https://github.com/login",
    )
    .favorite()
    .totp("KRSXG5CTMVRXEZLU", "GitHub"))?;
    p(login(
        "Apple ID",
        "alex.demo@icloud.com",
        "Ap9!xK2#mW7qRv4N",
        "https://appleid.apple.com",
    ))?;
    p(login(
        "Microsoft",
        "alex.demo@outlook.com",
        "Ms4%tY8@pQ1zLc6V",
        "https://login.live.com",
    )
    .totp("GEZDGNBVGY3TQOJQ", "Microsoft"))?;
    p(login(
        "Яндекс ID",
        "alex.demo",
        "Yx5^bN8!kD2wQr7M",
        "https://passport.yandex.ru",
    )
    .totp("MFRGGZDFMZTWQ2LK", "Yandex"))?;
    p(login(
        "Госуслуги",
        "+7 900 000-00-00",
        "Gu3&vH9#tE6pLm1X",
        "https://www.gosuslugi.ru",
    )
    .folder(&gov)
    .notes("СНИЛС: 000-000-000 00\nПодтверждение входа по SMS."))?;

    // Social: one 2FA, two share a password (reused).
    p(login(
        "Instagram",
        "alex.demo",
        "Summer2024!Beach",
        "https://www.instagram.com",
    )
    .folder(&social))?;
    p(login(
        "Facebook",
        "alex.demo@gmail.com",
        "Summer2024!Beach",
        "https://www.facebook.com",
    )
    .folder(&social))?;
    p(
        login("X", "@alexdemo", "Xw2!rT7#nB4qPz9K", "https://x.com/login")
            .folder(&social)
            .totp("ONSWG4TFORFTI3DB", "X"),
    )?;
    p(login(
        "Telegram",
        "+7 900 000-00-00",
        "",
        "https://web.telegram.org",
    )
    .folder(&social)
    .notes("Login by code on the phone. Cloud password is not set."))?;
    p(login(
        "Discord",
        "alexdemo",
        "Dc7@fK3!wR9tLp2N",
        "https://discord.com/login",
    )
    .folder(&social)
    .totp("NBSWY3DPO5XXE3DE", "Discord"))?;
    p(login(
        "Reddit",
        "alex_demo",
        "qwerty123",
        "https://www.reddit.com/login",
    )
    .folder(&social))?;

    // Shopping: a weak password reused on two sites, one stale.
    p(login(
        "Amazon",
        "alex.demo@gmail.com",
        "Am6#zQ1!vX8rKt3W",
        "https://www.amazon.com",
    )
    .folder(&shopping)
    .favorite())?;
    p(login("eBay", "alexdemo", "password1", "https://signin.ebay.com").folder(&shopping))?;
    p(login(
        "AliExpress",
        "alex.demo@gmail.com",
        "password1",
        "https://login.aliexpress.com",
    )
    .folder(&shopping))?;
    aged.push((
        p(login(
            "Ozon",
            "+7 900 000-00-00",
            "Oz4!kM8#qT2vRn6P",
            "https://www.ozon.ru",
        )
        .folder(&shopping))?,
        540,
    ));

    // Finance: logins and cards (valid, expiring soon, expired).
    p(login(
        "PayPal",
        "alex.demo@gmail.com",
        "Pp3$wL9!xV5qTz8M",
        "https://www.paypal.com/signin",
    )
    .folder(&finance)
    .totp("OBQXS4DBNRSXGZLD", "PayPal"))?;
    aged.push((
        p(login(
            "Revolut",
            "+44 7700 900000",
            "Rv8@nB2!kW6tQp4X",
            "https://app.revolut.com",
        )
        .folder(&finance))?,
        420,
    ));
    let (y, m) = year_month(now);
    let soon = format!("{:02}/{:02}", m, y % 100);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    let past = format!("{:02}/{:02}", pm, py % 100);
    let later = format!("{:02}/{:02}", m, (y + 3) % 100);
    p(card(
        "Visa Platinum",
        "4111 1111 1111 1111",
        &later,
        "123",
        "1234",
    )
    .folder(&finance)
    .favorite()
    .notes("Main card. Cashback 2% on travel."))?;
    p(
        card("Mastercard Gold", "5555 5555 5555 4444", &soon, "456", "")
            .folder(&finance)
            .notes("Expires soon: the bank sends the new one by mail."),
    )?;
    p(card("Мир", "2200 0000 0000 0004", &later, "789", "4321").folder(&finance))?;
    p(card("American Express", "3782 822463 10005", &past, "1234", "").folder(&finance))?;

    // Entertainment.
    p(login(
        "Netflix",
        "alex.demo@gmail.com",
        "Nf5!hR8#wQ3tLk7Z",
        "https://www.netflix.com/login",
    )
    .folder(&media))?;
    aged.push((
        p(login(
            "Spotify",
            "alexdemo",
            "Sp2@xM9!vK4rTq6B",
            "https://accounts.spotify.com",
        )
        .folder(&media))?,
        800,
    ));
    p(login(
        "Steam",
        "alexdemo_gamer",
        "St6#pW1!zN8qRv3L",
        "https://store.steampowered.com/login",
    )
    .folder(&media)
    .totp("MNUGC3DMMVXGOZJA", "Steam"))?;
    p(login(
        "YouTube",
        "alex.demo@gmail.com",
        "Tq7#vRm2!pLx9wZe",
        "https://www.youtube.com",
    )
    .folder(&media)
    .notes("Same Google account."))?;

    // Notes, unfiled and in a folder.
    p(note(
        "Google recovery codes",
        "1234 5678\n2345 6789\n3456 7890\n4567 8901\n5678 9012",
    )
    .favorite())?;
    p(note(
        "Home Wi-Fi",
        "Network: Demo-Home-5G\nPassword: correct-horse-battery-staple\nRouter admin: http://192.168.1.1 (admin / admin)",
    ))?;
    p(note(
        "Passport",
        "Number: 00 00 000000\nIssued: 01.01.2020\nValid until: 01.01.2030",
    )
    .folder(&gov))?;

    // ── Work ──────────────────────────────────────────────────────────────
    let work = Vault::create("Work", PASSWORD)?;
    store.insert_vault(&work)?;
    let infra = store.create_folder(&work, "Infrastructure", "#8F81FF")?;
    let tools = store.create_folder(&work, "Tools", "#2EC4B6")?;
    let w = |input: EntryInput| store.create_entry(&work, &input);

    w(login(
        "Slack",
        "alex@demo-corp.example",
        "Sl4!kQ9#wR2tVn7M",
        "https://demo-corp.slack.com",
    )
    .folder(&tools)
    .favorite())?;
    w(login(
        "Jira",
        "alex@demo-corp.example",
        "Jr7@vB3!xT8qLp5W",
        "https://demo-corp.atlassian.net",
    )
    .folder(&tools))?;
    w(login(
        "Notion",
        "alex@demo-corp.example",
        "Nt2#mK6!rW9vQz4X",
        "https://www.notion.so/login",
    )
    .folder(&tools))?;
    w(login(
        "Figma",
        "alex@demo-corp.example",
        "Fg8!tP3#kV7wRn2Q",
        "https://www.figma.com/login",
    )
    .folder(&tools))?;
    w(login(
        "AWS Console",
        "alex.demo",
        "Aw5$zR1!qN7tKx9V",
        "https://demo-corp.signin.aws.amazon.com/console",
    )
    .folder(&infra)
    .favorite()
    .totp("IFBEGRCFIZDUQSKK", "AWS")
    .notes("Account ID: 123456789012\nRole: Developer"))?;
    w(login(
        "Cloudflare",
        "alex@demo-corp.example",
        "Cf3@wL8!vT5qRm1Z",
        "https://dash.cloudflare.com/login",
    )
    .folder(&infra)
    .totp("KNSWY3DPMVXGQ2LT", "Cloudflare"))?;
    w(login(
        "GitLab",
        "alex.demo",
        "Gl6#xK2!pW9tVq4N",
        "https://gitlab.demo-corp.example/users/sign_in",
    )
    .folder(&infra))?;
    w(login(
        "Staging DB",
        "app",
        "admin",
        "postgres://db.staging.demo-corp.example:5432",
    )
    .folder(&infra)
    .notes("Read-only replica. Ask #infra for write access."))?;
    w(card("Corporate Visa", "4000 0566 5566 5556", &later, "321", "").favorite())?;
    w(note(
        "VPN",
        "Server: vpn.demo-corp.example\nProtocol: WireGuard\nConfig: ask IT",
    ))?;

    drop(store);

    // Backdate entries so the security report flags them as stale.
    let conn = rusqlite::Connection::open(&path)?;
    for (id, days) in &aged {
        let ts = now - days * DAY;
        conn.execute(
            "UPDATE entries SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
            rusqlite::params![ts, id],
        )?;
    }
    conn.pragma_update(None, "wal_checkpoint", "TRUNCATE")?;

    drop(conn);

    // Check it opens with the demo password, and what the audit finds.
    let store = Store::open(&path)?;
    println!("{}, master password \"{PASSWORD}\":", path.display());
    for meta in store.list_vaults()? {
        let name = meta.name.clone();
        let vault = Vault::unlock(meta, PASSWORD)?;
        let entries = store.list_entries(&vault)?;
        let r = vykey_core::audit::audit(&entries, now);
        println!(
            "  {name}: {} entries, {} folders; audit score {}, weak {}, reused {}, stale {}, 2FA {}, issues {}",
            r.total,
            store.list_folders(&vault)?.len(),
            r.score,
            r.weak,
            r.reused,
            r.stale,
            r.with_totp,
            r.issues.len(),
        );
    }
    Ok(())
}

fn login(title: &str, username: &str, password: &str, url: &str) -> EntryInput {
    let mut e = EntryInput::default();
    e.kind = EntryKind::Login;
    e.title = title.to_owned();
    e.username = Some(username.to_owned());
    e.password = Some(password.to_owned());
    e.url = Some(url.to_owned());
    e
}

fn card(title: &str, number: &str, expiry: &str, cvv: &str, pin: &str) -> EntryInput {
    let mut e = EntryInput::default();
    e.kind = EntryKind::Card;
    e.title = title.to_owned();
    e.card = Some(Card {
        holder: "ALEX DEMO".to_owned(),
        number: number.to_owned(),
        expiry: expiry.to_owned(),
        cvv: cvv.to_owned(),
        pin: pin.to_owned(),
    });
    e
}

fn note(title: &str, text: &str) -> EntryInput {
    let mut e = EntryInput::default();
    e.kind = EntryKind::Note;
    e.title = title.to_owned();
    e.notes = Some(text.to_owned());
    e
}

trait Build {
    fn favorite(self) -> Self;
    fn folder(self, id: &str) -> Self;
    fn notes(self, text: &str) -> Self;
    fn totp(self, secret: &str, issuer: &str) -> Self;
}

impl Build for EntryInput {
    fn favorite(mut self) -> Self {
        self.favorite = true;
        self
    }

    fn folder(mut self, id: &str) -> Self {
        self.folder = Some(id.to_owned());
        self
    }

    fn notes(mut self, text: &str) -> Self {
        self.notes = Some(text.to_owned());
        self
    }

    fn totp(mut self, secret: &str, issuer: &str) -> Self {
        self.totp_secret = Some(secret.to_owned());
        self.totp_issuer = Some(issuer.to_owned());
        self
    }
}

/// (year, month) of a unix timestamp, UTC.
fn year_month(unix: i64) -> (i64, i64) {
    let z = unix.div_euclid(DAY) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month)
}
