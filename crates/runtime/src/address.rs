//! A keyed address (D49): the identifier the store assigns to a record type identified by
//! `keyed_address`. The store hashes the type's name and its counter for the type, as
//! `<type>:<counter>` with the counter in decimal, with the domain's secret (HMAC-SHA-256, D47),
//! so two types never share an address (D137), keeps the last 40 hex digits, and writes the letters in Ethereum's
//! mixed-case check (EIP-55): a letter is upper case where the matching hex digit of the Keccak-256
//! digest of the lower-case address is 8 or more. The identifier leaves out Ethereum's `0x`, because
//! a record refuses a word that a YAML reader takes as a hexadecimal number (`pgc-ri2-snapshot`
//! SPECIFICATION §1.3); a reader writes `0x` in front where it shows the address. The same secret and
//! counter always give the same address, so a replay that holds the secret assigns what the first
//! run did.

/// The address for record type `kind` and counter `n`, with `secret`: 40 hex digits in EIP-55's
/// mixed case, without `0x`.
pub fn keyed_address(secret: &[u8], kind: &str, n: i64) -> String {
    let hash = pgc_ri2_host::keyed_hash(secret, format!("{kind}:{n}").as_bytes());
    checksummed(&hash[hash.len() - 40..])[2..].to_string()
}

/// `0x` and the 40 lower-case hex digits `hex`, in Ethereum's mixed-case check form (EIP-55).
pub fn checksummed(hex: &str) -> String {
    let digest = keccak256(hex.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in hex.chars().enumerate() {
        let nibble = (digest[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
        out.push(if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

const ROUNDS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const ROTATIONS: [[u32; 5]; 5] = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];

/// Keccak-f[1600], on the state as a[x][y].
fn permute(a: &mut [[u64; 5]; 5]) {
    for rc in ROUNDS {
        let c: [u64; 5] = std::array::from_fn(|x| a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4]);
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x][y] ^= d;
            }
        }
        let mut b = [[0u64; 5]; 5];
        for x in 0..5 {
            for y in 0..5 {
                b[y][(2 * x + 3 * y) % 5] = a[x][y].rotate_left(ROTATIONS[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] = b[x][y] ^ (!b[(x + 1) % 5][y] & b[(x + 2) % 5][y]);
            }
        }
        a[0][0] ^= rc;
    }
}

/// Keccak-256: the original Keccak padding (0x01), not SHA3-256's (0x06). The two give different
/// digests, and Ethereum's addresses use Keccak's.
fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while padded.len() % RATE != 0 {
        padded.push(0);
    }
    *padded.last_mut().unwrap() |= 0x80;
    let mut a = [[0u64; 5]; 5];
    for block in padded.chunks(RATE) {
        for j in 0..RATE / 8 {
            a[j % 5][j / 5] ^= u64::from_le_bytes(block[8 * j..8 * j + 8].try_into().unwrap());
        }
        permute(&mut a);
    }
    let mut out = [0u8; 32];
    for j in 0..4 {
        out[8 * j..8 * j + 8].copy_from_slice(&a[j % 5][j / 5].to_le_bytes());
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_meets_eip_55() {
        // EIP-55's published examples
        for a in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"] {
            assert_eq!(checksummed(&a[2..].to_lowercase()), a);
        }
    }

    #[test]
    fn the_same_secret_type_and_counter_give_the_same_address() {
        let secret = [7u8; 32];
        assert_eq!(keyed_address(&secret, "wallet", 1), keyed_address(&secret, "wallet", 1));
        assert_ne!(keyed_address(&secret, "wallet", 1), keyed_address(&secret, "wallet", 2));
        assert_ne!(keyed_address(&secret, "wallet", 1), keyed_address(&[8u8; 32], "wallet", 1));
        // two types with the same counter never share an address, so a wallet never shows its user's
        assert_ne!(keyed_address(&secret, "wallet", 1), keyed_address(&secret, "user", 1));
        assert_eq!(keyed_address(&secret, "wallet", 1).len(), 40);
        assert!(!keyed_address(&secret, "wallet", 1).starts_with("0x"));
    }
}
