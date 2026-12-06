#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // Non-UTF-8 argv (for example a `--haligward-bin` path) fails closed
    // with exit 2 instead of panicking inside `std::env::args`.
    let args = match sanctuary_cli::args::utf8_args(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{}", error.message);
            return std::process::ExitCode::from(error.exit);
        }
    };
    let result = sanctuary_cli::bootstrap(&args).and_then(|()| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(sanctuary_cli::run(&args))
    });
    match result {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("{}", error.message);
            std::process::ExitCode::from(error.exit)
        }
    }
}
