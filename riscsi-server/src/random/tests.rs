use super::*;

#[test]
fn fill_writes_every_byte() {
    // 4096 zero bytes from a working source is a 2^-32768 chance.
    let mut buf = vec![0_u8; 4096];
    fill(&mut buf).expect("getrandom");
    assert!(buf.iter().any(|&byte| byte != 0));
    let mut empty = [];
    fill(&mut empty).expect("an empty fill");
}

#[test]
fn challenges_differ() {
    let first = chap_challenge().expect("challenge");
    let second = chap_challenge().expect("challenge");
    assert_ne!(first, second);
}

#[test]
fn uuid_v4_has_its_version_and_variant() {
    let name = uuid_v4().expect("uuid");
    let groups: Vec<&str> = name.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    assert_eq!(lengths, [8, 4, 4, 4, 12]);
    assert!(
        name.chars()
            .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    assert!(groups[2].starts_with('4'), "version 4: {name}");
    assert!(
        groups[3].starts_with(['8', '9', 'a', 'b']),
        "RFC 9562 variant: {name}"
    );
    assert_ne!(name, uuid_v4().expect("uuid"));
}
