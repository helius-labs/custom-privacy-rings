use serde::Serialize;
use zeroize::Zeroizing;

/// A growing buffer can leave secret bytes in freed memory.
pub(crate) fn encode<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Zeroizing<String>, serde_json::Error> {
    let mut length = ByteCount::default();
    serde_json::to_writer(&mut length, value)?;
    let mut body = Zeroizing::new(vec![0; length.0]);
    let mut remaining = body.as_mut_slice();
    serde_json::to_writer(&mut remaining, value)?;
    let written = length.0 - remaining.len();
    body.truncate(written);
    String::from_utf8(core::mem::take(&mut *body))
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            serde::ser::Error::custom("invalid JSON encoding")
        })
}

#[derive(Default)]
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde::Serializer;

    use super::*;

    #[test]
    fn the_second_pass_cannot_outgrow_the_secret_buffer() {
        struct Growing(Cell<bool>);

        impl Serialize for Growing {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(if self.0.replace(true) { "longer" } else { "" })
            }
        }

        assert!(encode(&Growing(Cell::new(false))).is_err());
    }
}
