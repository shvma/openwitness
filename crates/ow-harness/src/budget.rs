use std::io::{self, Write};

use anyhow::{Context, Result};
use serde::Serialize;

pub struct JsonBudget {
    remaining: usize,
    label: &'static str,
}

impl JsonBudget {
    pub fn new(limit: usize, label: &'static str) -> Self {
        Self {
            remaining: limit,
            label,
        }
    }

    pub fn account(&mut self, value: &impl Serialize) -> Result<()> {
        let label = self.label;
        serde_json::to_writer(self.writer(io::sink()), value).context(label)
    }

    pub fn encode(mut self, value: &impl Serialize) -> Result<Vec<u8>> {
        let label = self.label;
        let mut output = Vec::new();
        let mut writer = self.writer(&mut output);
        serde_json::to_writer_pretty(&mut writer, value).context(label)?;
        writer.write_all(b"\n").context(label)?;
        Ok(output)
    }

    fn writer<W: Write>(&mut self, inner: W) -> BudgetWriter<'_, W> {
        BudgetWriter {
            budget: self,
            inner,
        }
    }
}

struct BudgetWriter<'a, W> {
    budget: &'a mut JsonBudget,
    inner: W,
}

impl<W: Write> Write for BudgetWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.budget.remaining {
            return Err(io::Error::other("aggregate JSON byte limit exceeded"));
        }
        let written = self.inner.write(bytes)?;
        self.budget.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn charges_aggregate_values_and_exact_pretty_output() {
        let value = json!(["a", "b"]);
        let mut budget = JsonBudget::new(9, "test JSON");
        budget.account(&value).unwrap();
        assert!(budget.account(&0).is_err());

        let mut expected = serde_json::to_vec_pretty(&value).unwrap();
        expected.push(b'\n');
        assert_eq!(
            JsonBudget::new(expected.len(), "test JSON")
                .encode(&value)
                .unwrap(),
            expected
        );
        assert!(
            JsonBudget::new(expected.len() - 1, "test JSON")
                .encode(&value)
                .is_err()
        );
    }
}
