//! Password generator tests.

use std::collections::HashSet;

use dlock_core::generator::{
    generate, generate_passphrase, generate_password, wordlist, GeneratorError, GeneratorOptions, SYMBOLS,
};

fn has(password: &str, test: impl Fn(char) -> bool) -> bool {
    password.chars().any(test)
}

fn is_symbol(c: char) -> bool {
    SYMBOLS.contains(&(c as u8))
}

#[test]
fn password_has_the_requested_length() {
    for length in [8, 20, 64] {
        assert_eq!(generate_password(length, true, true).expect("generate").len(), length);
    }
}

#[test]
fn password_length_outside_the_range_is_refused() {
    assert_eq!(generate_password(7, true, true), Err(GeneratorError::Length));
    assert_eq!(generate_password(65, true, true), Err(GeneratorError::Length));
}

#[test]
fn password_has_every_chosen_kind_of_character() {
    // Short passwords are the most likely to miss a kind, so check many of them.
    for _ in 0..200 {
        let password = generate_password(8, true, true).expect("generate");
        assert!(has(&password, |c| c.is_ascii_lowercase()), "{password}");
        assert!(has(&password, |c| c.is_ascii_uppercase()), "{password}");
        assert!(has(&password, |c| c.is_ascii_digit()), "{password}");
        assert!(has(&password, is_symbol), "{password}");
    }
}

#[test]
fn password_leaves_out_kinds_not_chosen() {
    for _ in 0..50 {
        let password = generate_password(32, false, false).expect("generate");
        assert!(password.chars().all(|c| c.is_ascii_alphabetic()), "{password}");

        let password = generate_password(32, true, false).expect("generate");
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()), "{password}");
        assert!(has(&password, |c| c.is_ascii_digit()), "{password}");

        let password = generate_password(32, false, true).expect("generate");
        assert!(!has(&password, |c| c.is_ascii_digit()), "{password}");
        assert!(has(&password, is_symbol), "{password}");
    }
}

#[test]
fn symbols_avoid_characters_sites_often_reject() {
    for &c in b"\"'\\` " {
        assert!(!SYMBOLS.contains(&c), "{}", c as char);
    }
}

#[test]
fn passwords_differ() {
    let passwords: HashSet<String> = (0..1000).map(|_| generate_password(12, true, true).expect("generate")).collect();
    assert_eq!(passwords.len(), 1000);
}

#[test]
fn every_character_kind_appears_across_many_passwords() {
    let all: HashSet<char> = (0..300)
        .flat_map(|_| generate_password(64, true, true).expect("generate").chars().collect::<Vec<_>>())
        .collect();
    // 26 + 26 + 10 letters/digits + every symbol; missing ones would mean a broken alphabet.
    assert_eq!(all.len(), 62 + SYMBOLS.len());
}

#[test]
fn wordlist_has_7776_unique_lowercase_words() {
    let words = wordlist();
    assert_eq!(words.len(), 7776);
    assert_eq!(words.iter().collect::<HashSet<_>>().len(), 7776);
    assert!(words.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
    assert_eq!(words.first(), Some(&"abacus"));
}

#[test]
fn passphrase_has_the_requested_words_and_separator() {
    let list: HashSet<&str> = wordlist().into_iter().collect();
    for (count, separator) in [(3, "."), (5, "_"), (10, " ")] {
        let phrase = generate_passphrase(count, separator, false).expect("generate");
        let words: Vec<&str> = phrase.split(separator).collect();
        assert_eq!(words.len(), count, "{phrase}");
        assert!(words.iter().all(|w| list.contains(w)), "{phrase}");
    }
}

#[test]
fn passphrase_can_capitalize_words() {
    let phrase = generate_passphrase(5, " ", true).expect("generate");
    for word in phrase.split(' ') {
        assert!(word.starts_with(|c: char| c.is_ascii_uppercase()), "{phrase}");
        assert!(word.chars().skip(1).all(|c| c.is_ascii_lowercase() || c == '-'), "{phrase}");
    }
}

#[test]
fn passphrase_options_outside_the_range_are_refused() {
    assert_eq!(generate_passphrase(2, "-", false), Err(GeneratorError::WordCount));
    assert_eq!(generate_passphrase(11, "-", false), Err(GeneratorError::WordCount));
    assert_eq!(generate_passphrase(5, "/", false), Err(GeneratorError::Separator));
    assert_eq!(generate_passphrase(5, "", false), Err(GeneratorError::Separator));
}

#[test]
fn passphrases_differ() {
    let phrases: HashSet<String> = (0..200).map(|_| generate_passphrase(4, "-", false).expect("generate")).collect();
    assert_eq!(phrases.len(), 200);
}

#[test]
fn generate_follows_the_options() {
    let password = generate(&GeneratorOptions::Random { length: 16, digits: false, symbols: false }).expect("generate");
    assert_eq!(password.len(), 16);
    let phrase = generate(&GeneratorOptions::Passphrase {
        words: 4,
        separator: "-".to_string(),
        capitalize: false,
    })
    .expect("generate");
    assert!(phrase.split('-').count() >= 4);
}
