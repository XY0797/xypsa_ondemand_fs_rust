use std::env;
use std::fs::File;
use std::io::copy;
use std::path::PathBuf;
use xypsa_core::archive_writer::{ ArchiveBuilder, EncryptionType };

fn print_help() {
    println!("XYPSA Archive Tool");
    println!();
    println!("Usage: xypsa <command> [options]");
    println!();
    println!("Commands:");
    println!("  help        Show this help message");
    println!("  create      Create a new archive");
    println!();
    println!("Options for create:");
    println!("  -e, --encrypt <type>  Encryption type: none, data-only, index-and-data");
    println!("  -p, --password <pwd>  Password for encryption");
    println!("  -c, --comment <text>  Archive comment");
    println!("  -o, --output <file>   Output archive file");
    println!("  <files...>            Files to add to archive");
    println!("  <dirs...>             Directories to add to archive (recursive)");
    println!(
        "Note: If the value of any field contains spaces or quotation marks, enclose it in quotes."
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        print_help();
        return;
    }

    match args[1].as_str() {
        "help" | "-h" | "--help" => {
            print_help();
        }
        "create" => {
            if let Err(e) = run_create(&args[2..]) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            print_help();
            std::process::exit(1);
        }
    }
}

fn run_create(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut encrypt_type = EncryptionType::None;
    let mut password: Option<String> = None;
    let mut comment = String::new();
    let mut output: Option<PathBuf> = None;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-e" | "--encrypt" => {
                if i + 1 >= args.len() {
                    return Err("Missing value for --encrypt".into());
                }
                encrypt_type = match args[i + 1].as_str() {
                    "none" => EncryptionType::None,
                    "data-only" => EncryptionType::EncryptDataOnly,
                    "index-and-data" => EncryptionType::EncryptIndexAndData,
                    _ => {
                        return Err("Invalid encryption type".into());
                    }
                };
                i += 2;
            }
            "-p" | "--password" => {
                if i + 1 >= args.len() {
                    return Err("Missing value for --password".into());
                }
                let tmp = &args[i + 1];
                password = if tmp.starts_with('"') && tmp.ends_with('"') {
                    Some(tmp[1..tmp.len() - 1].to_string())
                } else {
                    Some(tmp.to_string())
                };
                i += 2;
            }
            "-c" | "--comment" => {
                if i + 1 >= args.len() {
                    return Err("Missing value for --comment".into());
                }
                let tmp = &args[i + 1];
                comment = if tmp.starts_with('"') && tmp.ends_with('"') {
                    tmp[1..tmp.len() - 1].to_string()
                } else {
                    tmp.to_string()
                };
                i += 2;
            }
            "-o" | "--output" => {
                if i + 1 >= args.len() {
                    return Err("Missing value for --output".into());
                }
                let tmp = &args[i + 1];
                output = if tmp.starts_with('"') && tmp.ends_with('"') {
                    Some(PathBuf::from(&tmp[1..tmp.len() - 1]))
                } else {
                    Some(PathBuf::from(tmp))
                };
                i += 2;
            }
            arg if arg.starts_with('-') => {
                return Err(format!("Unknown option: {}", arg).into());
            }
            _ => {
                let tmp = &args[i];
                let path = if tmp.starts_with('"') && tmp.ends_with('"') {
                    PathBuf::from(&tmp[1..tmp.len() - 1])
                } else {
                    PathBuf::from(tmp)
                };
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
                i += 1;
            }
        }
    }

    if files.is_empty() && dirs.is_empty() {
        return Err("No files or directories specified".into());
    }

    let output = match output {
        Some(p) => p,
        None => { PathBuf::from("output.xypsa") }
    };

    let mut builder = ArchiveBuilder::new(encrypt_type, password.as_deref());
    builder.comment(&comment);

    for file in &files {
        builder.add_file(file);
    }

    for dir in &dirs {
        builder.add_dir(dir);
    }

    let writer = builder.build()?;

    println!("Archive size: {} bytes", writer.len());

    let mut output_file = File::create(&output)?;
    let mut reader = writer;
    let copied = copy(&mut reader, &mut output_file)?;
    println!("Written {} bytes to {}", copied, output.display());

    Ok(())
}
