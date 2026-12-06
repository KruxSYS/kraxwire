//! `kraxwire-update.exe`: see `kraxwire_update::cli::USAGE` and the exit-code table.

use kraxwire_update::{cli, exitcode};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match cli::parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("kraxwire-update: {e}\n\n{}", cli::USAGE);
            std::process::exit(exitcode::USAGE);
        }
    };
    if args.help {
        println!("{}\n\n{}", cli::USAGE, exitcode::TABLE);
        return;
    }
    if args.version {
        println!("kraxwire-update {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    std::process::exit(run(&args));
}

#[cfg(windows)]
fn run(args: &cli::Args) -> i32 {
    kraxwire_update::win::app::run(args)
}

#[cfg(not(windows))]
fn run(_args: &cli::Args) -> i32 {
    eprintln!("kraxwire-update updates a Windows installation of Kraxwire; it does nothing on this platform");
    exitcode::USAGE
}
