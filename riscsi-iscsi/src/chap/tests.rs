use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn md5_is_algorithm_5() {
    assert_eq!(ChapAlgorithm::Md5.code(), 5);
    assert_eq!(ChapAlgorithm::SUPPORTED, &[ChapAlgorithm::Md5]);
}

#[test]
fn select_takes_the_first_supported_offer() {
    assert_eq!(ChapAlgorithm::select("5"), Some(ChapAlgorithm::Md5));
    assert_eq!(ChapAlgorithm::select("7,6,5"), Some(ChapAlgorithm::Md5));
    assert_eq!(ChapAlgorithm::select("5,6,7,8"), Some(ChapAlgorithm::Md5));
}

#[test]
fn select_refuses_an_offer_without_a_supported_algorithm() {
    for offered in ["", "56", "6,7,8", "05", "0x5", "5abc", " 5"] {
        assert_eq!(ChapAlgorithm::select(offered), None, "offer {offered:?}");
    }
}

#[test]
fn md5_response_digests_identifier_secret_and_challenge() {
    let challenge: Vec<u8> = (0..16).collect();
    assert_eq!(
        hex(&ChapAlgorithm::Md5.response(7, b"0123456789abcdef", &challenge)),
        "86bb99a6fb1680ed708b78e577a63162"
    );
    assert_eq!(
        hex(&ChapAlgorithm::Md5.response(255, b"secret-of-twelve", &[0xaa; 1024])),
        "fba8eb4f69c140e60de3782225201e7e"
    );
}

#[test]
fn responses_match_only_when_equal() {
    assert!(responses_match(b"abcd", b"abcd"));
    assert!(!responses_match(b"abcd", b"abce"));
    assert!(!responses_match(b"abcd", b"abc"));
    assert!(!responses_match(b"abcd", b""));
}
