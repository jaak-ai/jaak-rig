//! One local child, one durable answer, then exit. No cluster API or network client.
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    process::Command,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err("expected runner, profiles, input and output root".into());
    }
    let id = env::var("JOB_ID")?;
    if id.is_empty()
        || id.len() > 63
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("invalid job id".into());
    }
    let profile = env::var("PROFILE")?;
    if !matches!(profile.as_str(), "triage" | "observer") {
        return Err("unknown profile".into());
    }
    let input = PathBuf::from(&args[2]);
    let root = PathBuf::from(&args[3]);
    let dir = root.join(&id);
    // Atomic exclusive claim. Never replace or reuse another run's files.
    fs::create_dir(&dir)?;
    File::open(&root)?.sync_all()?;
    let data = Command::new(&args[0])
        .env_clear()
        .arg("run")
        .arg("--profile")
        .arg(PathBuf::from(&args[1]).join(profile))
        .arg("--input")
        .arg(input.join("alert.json"))
        .arg("--snapshot")
        .arg(input.join("observations.json"))
        .arg("--journal")
        .arg(dir.join("audit.jsonl"))
        .output()?;
    if !data.status.success() || data.stdout.is_empty() {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(dir.join("failed.txt"))?;
        f.write_all(b"Processing failed. Inspect the audit before retrying.\n")?;
        f.sync_all()?;
        File::open(&dir)?.sync_all()?;
        return Err("processing failed".into());
    }
    let tmp = dir.join("response.partial");
    let mut out = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    out.write_all(&data.stdout)?;
    out.sync_all()?;
    drop(out);
    fs::rename(tmp, dir.join("response.json"))?;
    File::open(&dir)?.sync_all()?;
    io::stdout().lock().write_all(&data.stdout)?;
    Ok(())
}
