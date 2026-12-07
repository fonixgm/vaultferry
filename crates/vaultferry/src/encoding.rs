use data_encoding::{Specification, BASE32_NOPAD, BASE64, BASE64URL_NOPAD};

pub fn b64url(data: &[u8]) -> String {
    BASE64URL_NOPAD.encode(data)
}

pub fn b64(data: &[u8]) -> String {
    BASE64.encode(data)
}

pub fn b64_decode_lenient(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .trim()
        .trim_end_matches('=')
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    let mut spec: Specification = BASE64URL_NOPAD.specification();
    spec.check_trailing_bits = false;
    let encoding = spec.encoding().ok()?;
    encoding.decode(cleaned.as_bytes()).ok()
}

pub fn b32(data: &[u8]) -> String {
    BASE32_NOPAD.encode(data)
}

pub fn b32_decode_lenient(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '=' | '\t' | '\n' | '\r'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut spec = BASE32_NOPAD.specification();
    spec.check_trailing_bits = false;
    let encoding = spec.encoding().ok()?;
    encoding.decode(cleaned.as_bytes()).ok()
}

pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        return None;
    }
    cleaned
        .chunks(2)
        .map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_accepts_both_alphabets_and_padding() {
        let data = [0xfb, 0xff, 0x01, 0x02];
        assert_eq!(b64_decode_lenient(&b64(&data)).as_deref(), Some(&data[..]));
        assert_eq!(
            b64_decode_lenient(&b64url(&data)).as_deref(),
            Some(&data[..])
        );
        assert_eq!(b64_decode_lenient("+/8BAg==").as_deref(), Some(&data[..]));
    }

    #[test]
    fn base32_is_forgiving() {
        assert_eq!(
            b32_decode_lenient("jbsw y3dp-ehpk 3pxp").as_deref(),
            Some(&b"Hello!\xde\xad\xbe\xef"[..])
        );
        assert_eq!(b32(b"Hello!\xde\xad\xbe\xef"), "JBSWY3DPEHPK3PXP");
        assert!(b32_decode_lenient("").is_none());
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(
            hex_decode("DEADbeef").as_deref(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
        assert_eq!(hex(&[0xde, 0xad]), "dead");
        assert!(hex_decode("abc").is_none());
    }
}
