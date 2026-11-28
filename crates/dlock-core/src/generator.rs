//! Password and passphrase generator. Every random choice comes from the operating system's secure
//! random source (`SysRng`) through `rand`'s unbiased sampling, so each character or word is
//! equally likely.

use std::ops::RangeInclusive;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::seq::IndexedRandom;
use serde::Deserialize;

pub const PASSWORD_LENGTHS: RangeInclusive<usize> = 8..=64;
pub const PASSPHRASE_WORDS: RangeInclusive<usize> = 3..=10;
/// Separators a passphrase can use between its words.
pub const SEPARATORS: [&str; 4] = ["-", ".", "_", " "];

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// No quotes, backslash, backtick or space: some websites and apps reject them.
pub const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?/~";

/// EFF's large wordlist for passphrases: 7,776 words, ~12.9 bits each (CC BY 3.0, see
/// `assets/README.md`). Each line is a dice number, a tab and the word.
const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");

/// What to generate, as the UI sends it.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GeneratorOptions {
    Random { length: usize, digits: bool, symbols: bool },
    Passphrase { words: usize, separator: String, capitalize: bool },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeneratorError {
    #[error("the length must be between {} and {}", PASSWORD_LENGTHS.start(), PASSWORD_LENGTHS.end())]
    Length,
    #[error("the number of words must be between {} and {}", PASSPHRASE_WORDS.start(), PASSPHRASE_WORDS.end())]
    WordCount,
    #[error("unsupported separator")]
    Separator,
}

pub fn generate(options: &GeneratorOptions) -> Result<String, GeneratorError> {
    match options {
        GeneratorOptions::Random { length, digits, symbols } => generate_password(*length, *digits, *symbols),
        GeneratorOptions::Passphrase { words, separator, capitalize } => {
            generate_passphrase(*words, separator, *capitalize)
        }
    }
}

/// A random password of `length` characters with upper- and lowercase letters, plus digits and/or
/// symbols if chosen. It contains at least one character of every chosen kind: passwords missing
/// one are thrown away and drawn again, so every valid password stays equally likely.
pub fn generate_password(length: usize, digits: bool, symbols: bool) -> Result<String, GeneratorError> {
    if !PASSWORD_LENGTHS.contains(&length) {
        return Err(GeneratorError::Length);
    }
    let mut classes = vec![LOWERCASE, UPPERCASE];
    if digits {
        classes.push(DIGITS);
    }
    if symbols {
        classes.push(SYMBOLS);
    }
    let alphabet: Vec<u8> = classes.concat();

    let mut rng = os_rng();
    loop {
        let password: Vec<u8> = (0..length)
            .map(|_| *alphabet.choose(&mut rng).unwrap_or(&b'a'))
            .collect();
        if classes.iter().all(|class| password.iter().any(|c| class.contains(c))) {
            // Only ASCII bytes were chosen, so this is valid UTF-8.
            return Ok(password.into_iter().map(char::from).collect());
        }
    }
}

/// A passphrase of random words from the EFF wordlist, e.g. `cactus-jogging-lumber-…`.
pub fn generate_passphrase(words: usize, separator: &str, capitalize: bool) -> Result<String, GeneratorError> {
    if !PASSPHRASE_WORDS.contains(&words) {
        return Err(GeneratorError::WordCount);
    }
    if !SEPARATORS.contains(&separator) {
        return Err(GeneratorError::Separator);
    }
    let list = wordlist();
    let mut rng = os_rng();
    let chosen: Vec<String> = (0..words)
        .map(|_| {
            let word = *list.choose(&mut rng).unwrap_or(&"word");
            if capitalize { capitalized(word) } else { word.to_string() }
        })
        .collect();
    Ok(chosen.join(separator))
}

/// The words of the bundled wordlist.
pub fn wordlist() -> Vec<&'static str> {
    WORDLIST
        .lines()
        .filter_map(|line| line.split('\t').nth(1))
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .collect()
}

/// The OS random source as an infallible generator. If the OS can't provide random numbers this
/// panics: the system is broken and nothing secure can be generated (vault data isn't touched).
fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}
