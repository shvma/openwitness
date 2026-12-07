use anyhow::{Result, bail};
use ow_fixture::{Mode, run};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = match args.as_slice() {
        [flag, mode] if flag == "--mode" => match mode.as_str() {
            "baseline" => Mode::Baseline,
            "compatible" => Mode::Compatible,
            "acl-drift" => Mode::AclDrift,
            "label-drift" => Mode::LabelDrift,
            _ => bail!("unsupported fixture mode"),
        },
        _ => bail!("usage: ow-fixture --mode baseline|compatible|acl-drift|label-drift"),
    };
    run(mode)
}
