use super::*;

fn hex(digest: [u8; MD5_LEN]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn md5(data: &[u8]) -> String {
    let mut md5 = Md5::new();
    md5.update(data);
    hex(md5.finish())
}

#[test]
fn rfc_1321_test_suite() {
    // RFC 1321 A.5.
    let suite = [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (message, digest) in suite {
        assert_eq!(md5(message.as_bytes()), digest, "MD5 of {message:?}");
    }
}

#[test]
fn padding_at_the_block_boundaries() {
    // 55 bytes leave room for the length, 56 need another block, 64 fill one.
    assert_eq!(md5(&[b'a'; 55]), "ef1772b6dff9a122358552954ad0df65");
    assert_eq!(md5(&[b'a'; 56]), "3b0c8ac703f828b04c6c197006d17218");
    assert_eq!(md5(&[b'a'; 64]), "014842d480b571495a4a0363793f7367");
}

#[test]
fn parts_give_the_digest_of_the_whole() {
    let message: Vec<u8> = (0..1000_u32)
        .map(|idx| u8::try_from(idx % 251).expect("below 251"))
        .collect();
    assert_eq!(md5(&message), "a24f1e3ef66950e1327f210e3997ba2c");
    for split in [1, 7, 63, 64, 65, 500] {
        let mut parts = Md5::new();
        for chunk in message.chunks(split) {
            parts.update(chunk);
        }
        assert_eq!(
            hex(parts.finish()),
            "a24f1e3ef66950e1327f210e3997ba2c",
            "parts of {split} bytes"
        );
    }
}
