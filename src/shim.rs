//! Fake `systemd-run`. The sandbox has neither systemd nor a bus: a program
//! that delegates to `systemd-run` (game launchers) would fail. This stand-in
//! ignores the unit and limit options, and runs the command in place.

use std::os::unix::process::CommandExt;
use std::process::Command;

pub const NAME: &str = "systemd-run";

/// systemd-run options followed by a separate value.
const WITH_VALUE: [&str; 16] = [
    "-p",
    "--property",
    "-u",
    "--unit",
    "-E",
    "--setenv",
    "--slice",
    "--description",
    "-M",
    "--machine",
    "--uid",
    "--gid",
    "--nice",
    "--working-directory",
    "--on-calendar",
    "--on-active",
];

pub fn command(args: &[String]) -> &[String] {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return &args[i + 1..];
        }
        if !a.starts_with('-') {
            break;
        }
        i += if WITH_VALUE.contains(&a) { 2 } else { 1 };
    }
    &args[i.min(args.len())..]
}

pub fn run(args: &[String]) -> i32 {
    let Some((program, rest)) = command(args).split_first() else {
        return 0;
    };
    let err = Command::new(program).args(rest).exec();
    eprintln!("{NAME} (donjon): {program}: {err}");
    127
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(line: &str) -> Vec<String> {
        let args: Vec<String> = line.split(' ').map(String::from).collect();
        command(&args).to_vec()
    }

    #[test]
    fn keeps_only_the_command() {
        assert_eq!(
            cmd("--user --scope --collect -q --unit um-1 -p MemoryMax=1M -- unshare -r true"),
            ["unshare", "-r", "true"]
        );
        assert_eq!(
            cmd("--user --unit=x --setenv=A=1 -- run.sh warm"),
            ["run.sh", "warm"]
        );
        assert_eq!(cmd("--user -p Nice=19 echo hi"), ["echo", "hi"]);
        assert!(cmd("--user --scope").is_empty());
    }
}
