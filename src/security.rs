use std::path::Path;

use anyhow::Result;

use crate::{git, store::Store};

pub fn cli(args: &[String]) -> Result<i32> {
    match args {
        [action, root] if action == "stage-store" => git::stage_store(&Store::local(root.into())?)?,
        [action, root, mode] if action == "pre-receive" && mode == "--store" => {
            git::pre_receive(Path::new(root), mode, "")?;
        }
        [action, root, mode, argument] if action == "pre-receive" => {
            git::pre_receive(Path::new(root), mode, argument)?;
        }
        _ => {
            return Err(crate::help::invalid_arguments(&[
                "security",
                args.first().map_or("", String::as_str),
            ]));
        }
    }
    Ok(0)
}
