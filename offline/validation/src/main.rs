// One JSON request per line. Never echo supplied configuration or parser errors.
use std::io::{self, BufRead, Read, Write};
use studio_validation::{predict, MAX, VERSION};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = input
            .by_ref()
            .take((2 * MAX + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if n > 2 * MAX {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let result = serde_json::from_slice::<serde_json::Value>(&line)
            .ok()
            .and_then(|v| {
                if v.as_object()?.len() != 3 || v["target"] != VERSION {
                    return None;
                }
                predict(v["base"].as_str()?, v["change"].as_str()?)
            });
        serde_json::to_writer(&mut output, &result)?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}
