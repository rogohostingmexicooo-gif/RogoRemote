use rand::rngs::OsRng;
use rand::RngCore;

pub const PASSWORD_LENGTH: usize = 10;

const ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

pub fn valid_password(value: &str) -> bool {
    value.len() == PASSWORD_LENGTH
        && value.bytes().all(|b| ALPHABET.contains(&b))
}

pub fn generate_password() -> Result<String, rand::Error> {
    let mut rng = OsRng;
    let mut output = String::with_capacity(PASSWORD_LENGTH);

    let limit = 256usize - (256usize % ALPHABET.len());

    while output.len() < PASSWORD_LENGTH {
        let mut byte = [0u8; 1];

        rng.try_fill_bytes(&mut byte)?;

        let value = byte[0] as usize;

        if value < limit {
            output.push(
                ALPHABET[value % ALPHABET.len()] as char
            );
        }
    }

    Ok(output)
}

pub fn regenerate_password(
    previous: &str
) -> Result<String, rand::Error> {
    loop {
        let candidate = generate_password()?;

        if candidate != previous {
            return Ok(candidate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn password_format() {
        for _ in 0..10000 {
            let password = generate_password().unwrap();
            assert!(valid_password(&password));
        }
    }

    #[test]
    fn uniqueness_sample() {
        let mut seen = HashSet::new();

        for _ in 0..10000 {
            assert!(seen.insert(
                generate_password().unwrap()
            ));
        }
    }

    #[test]
    fn manual_regeneration() {
        let mut previous = generate_password().unwrap();

        for _ in 0..1000 {
            let next = regenerate_password(
                &previous
            ).unwrap();

            assert_ne!(previous, next);
            assert!(valid_password(&next));

            previous = next;
        }
    }

    #[test]
    fn invalid_passwords() {
        assert!(!valid_password(""));
        assert!(!valid_password("123"));
        assert!(!valid_password("0000000000"));
        assert!(!valid_password("AAAAAAAAA!"));
        assert!(!valid_password("AAAAAAAAAAA"));
    }
}

#[cfg(windows)]
pub mod dpapi;

#[cfg(windows)]
pub mod storage;
