//! Russian GOST cryptography, implemented in Rust from the standards.
//!
//! * Kuznyechik block cipher — GOST R 34.12-2015 (RFC 7801), 128-bit
//!   block, 256-bit key.
//! * Streebog hash — GOST R 34.11-2012 (RFC 6986), 256-bit (and 512-bit).
//!
//! The implementations are verified against the published RFC test
//! vectors in the unit tests below. This is an independent software
//! implementation; it is NOT certified GOST compliance, and no such
//! claim is made anywhere in Hogg Legal.

/// Shared nonlinear bijection Pi (RFC 7801 section 4.1 / RFC 6986 6.2).
pub const PI: [u8; 256] = [
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193, 
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79, 
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31, 
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204, 
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177, 
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87, 
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3, 
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59, 
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137, 
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182, 
];

// ---------------------------------------------------------------- Kuznyechik

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    // GF(2^8) modulo p(x) = x^8 + x^7 + x^6 + x + 1.
    let mut r: u8 = 0;
    while b != 0 {
        if b & 1 != 0 { r ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0xc3; }
        b >>= 1;
    }
    r
}

const L_COEF: [u8; 16] = [148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1];

fn kuz_s(a: &mut [u8; 16]) { for x in a.iter_mut() { *x = PI[*x as usize]; } }

fn kuz_r(a: &[u8; 16]) -> [u8; 16] {
    let mut l: u8 = 0;
    for i in 0..16 { l ^= gf_mul(L_COEF[i], a[i]); }
    let mut out = [0u8; 16];
    out[0] = l;
    out[1..].copy_from_slice(&a[..15]);
    out
}

fn kuz_l(a: &[u8; 16]) -> [u8; 16] {
    let mut x = *a;
    for _ in 0..16 { x = kuz_r(&x); }
    x
}

fn kuz_lsx(k: &[u8; 16], a: &[u8; 16]) -> [u8; 16] {
    let mut x = [0u8; 16];
    for i in 0..16 { x[i] = a[i] ^ k[i]; }
    kuz_s(&mut x);
    kuz_l(&x)
}

fn kuz_round_keys(key: &[u8; 32]) -> [[u8; 16]; 10] {
    let mut ks = [[0u8; 16]; 10];
    ks[0].copy_from_slice(&key[..16]);
    ks[1].copy_from_slice(&key[16..]);
    for pair in 0..4 {
        let (mut a1, mut a0) = (ks[2 * pair], ks[2 * pair + 1]);
        for j in 1..=8usize {
            let mut c_in = [0u8; 16];
            c_in[15] = (8 * pair + j) as u8;
            let c = kuz_l(&c_in);
            let f = kuz_lsx(&c, &a1);
            let mut next = [0u8; 16];
            for i in 0..16 { next[i] = f[i] ^ a0[i]; }
            a0 = a1;
            a1 = next;
        }
        ks[2 * pair + 2] = a1;
        ks[2 * pair + 3] = a0;
    }
    ks
}

/// Encrypt one 16-byte block with Kuznyechik (GOST R 34.12-2015).
pub fn kuznyechik_encrypt_block(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let ks = kuz_round_keys(key);
    let mut x = *block;
    for k in ks.iter().take(9) { x = kuz_lsx(k, &x); }
    for i in 0..16 { x[i] ^= ks[9][i]; }
    x
}

/// Kuznyechik in counter (CTR) mode: XOR with the keystream generated
/// from `nonce` as the initial 128-bit counter (big-endian increment).
/// Encryption and decryption are the same operation. The nonce must
/// never repeat under the same key; backup archives use a fresh random
/// 128-bit nonce and a fresh salt-derived key per archive.
pub fn kuznyechik_ctr(key: &[u8; 32], nonce: &[u8; 16], data: &mut [u8]) {
    let ks = kuz_round_keys(key);
    let mut counter = u128::from_be_bytes(*nonce);
    for chunk in data.chunks_mut(16) {
        let mut x = counter.to_be_bytes();
        for k in ks.iter().take(9) { x = kuz_lsx(k, &x); }
        for i in 0..16 { x[i] ^= ks[9][i]; }
        for (d, s) in chunk.iter_mut().zip(x.iter()) { *d ^= *s; }
        counter = counter.wrapping_add(1);
    }
}

// ------------------------------------------------------------------ Streebog

const TAU: [usize; 64] = [
    0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57,
    2, 10, 18, 26, 34, 42, 50, 58, 3, 11, 19, 27, 35, 43, 51, 59,
    4, 12, 20, 28, 36, 44, 52, 60, 5, 13, 21, 29, 37, 45, 53, 61,
    6, 14, 22, 30, 38, 46, 54, 62, 7, 15, 23, 31, 39, 47, 55, 63,
];

/// Linear transformation matrix A rows (RFC 6986 section 6.4).
const A_MATRIX: [u64; 64] = [
0x8e20faa72ba0b470, 0x47107ddd9b505a38, 0xad08b0e0c3282d1c, 0xd8045870ef14980e, 0x6c022c38f90a4c07, 0x3601161cf205268d, 0x1b8e0b0e798c13c8, 0x83478b07b2468764, 0xa011d380818e8f40, 0x5086e740ce47c920, 0x2843fd2067adea10, 0x14aff010bdd87508, 0x0ad97808d06cb404, 0x05e23c0468365a02, 0x8c711e02341b2d01, 0x46b60f011a83988e, 0x90dab52a387ae76f, 0x486dd4151c3dfdb9, 0x24b86a840e90f0d2, 0x125c354207487869, 0x092e94218d243cba, 0x8a174a9ec8121e5d, 0x4585254f64090fa0, 0xaccc9ca9328a8950, 0x9d4df05d5f661451, 0xc0a878a0a1330aa6, 0x60543c50de970553, 0x302a1e286fc58ca7, 0x18150f14b9ec46dd, 0x0c84890ad27623e0, 0x0642ca05693b9f70, 0x0321658cba93c138, 0x86275df09ce8aaa8, 0x439da0784e745554, 0xafc0503c273aa42a, 0xd960281e9d1d5215, 0xe230140fc0802984, 0x71180a8960409a42, 0xb60c05ca30204d21, 0x5b068c651810a89e, 0x456c34887a3805b9, 0xac361a443d1c8cd2, 0x561b0d22900e4669, 0x2b838811480723ba, 0x9bcf4486248d9f5d, 0xc3e9224312c8c1a0, 0xeffa11af0964ee50, 0xf97d86d98a327728, 0xe4fa2054a80b329c, 0x727d102a548b194e, 0x39b008152acb8227, 0x9258048415eb419d, 0x492c024284fbaec0, 0xaa16012142f35760, 0x550b8e9e21f7a530, 0xa48b474f9ef5dc18, 0x70a6a56e2440598e, 0x3853dc371220a247, 0x1ca76e95091051ad, 0x0edd37c48a08a6d8, 0x07e095624504536c, 0x8d70c431ac02a736, 0xc83862965601dd1b, 0x641c314b2b8ee083
];

/// Iteration constants C[1..=12] (RFC 6986 section 6.5), RFC byte order.
const C_CONSTANTS: [[u8; 64]; 12] = [
    [0xb1, 0x08, 0x5b, 0xda, 0x1e, 0xca, 0xda, 0xe9, 0xeb, 0xcb, 0x2f, 0x81, 0xc0, 0x65, 0x7c, 0x1f, 0x2f, 0x6a, 0x76, 0x43, 0x2e, 0x45, 0xd0, 0x16, 0x71, 0x4e, 0xb8, 0x8d, 0x75, 0x85, 0xc4, 0xfc, 0x4b, 0x7c, 0xe0, 0x91, 0x92, 0x67, 0x69, 0x01, 0xa2, 0x42, 0x2a, 0x08, 0xa4, 0x60, 0xd3, 0x15, 0x05, 0x76, 0x74, 0x36, 0xcc, 0x74, 0x4d, 0x23, 0xdd, 0x80, 0x65, 0x59, 0xf2, 0xa6, 0x45, 0x07],
    [0x6f, 0xa3, 0xb5, 0x8a, 0xa9, 0x9d, 0x2f, 0x1a, 0x4f, 0xe3, 0x9d, 0x46, 0x0f, 0x70, 0xb5, 0xd7, 0xf3, 0xfe, 0xea, 0x72, 0x0a, 0x23, 0x2b, 0x98, 0x61, 0xd5, 0x5e, 0x0f, 0x16, 0xb5, 0x01, 0x31, 0x9a, 0xb5, 0x17, 0x6b, 0x12, 0xd6, 0x99, 0x58, 0x5c, 0xb5, 0x61, 0xc2, 0xdb, 0x0a, 0xa7, 0xca, 0x55, 0xdd, 0xa2, 0x1b, 0xd7, 0xcb, 0xcd, 0x56, 0xe6, 0x79, 0x04, 0x70, 0x21, 0xb1, 0x9b, 0xb7],
    [0xf5, 0x74, 0xdc, 0xac, 0x2b, 0xce, 0x2f, 0xc7, 0x0a, 0x39, 0xfc, 0x28, 0x6a, 0x3d, 0x84, 0x35, 0x06, 0xf1, 0x5e, 0x5f, 0x52, 0x9c, 0x1f, 0x8b, 0xf2, 0xea, 0x75, 0x14, 0xb1, 0x29, 0x7b, 0x7b, 0xd3, 0xe2, 0x0f, 0xe4, 0x90, 0x35, 0x9e, 0xb1, 0xc1, 0xc9, 0x3a, 0x37, 0x60, 0x62, 0xdb, 0x09, 0xc2, 0xb6, 0xf4, 0x43, 0x86, 0x7a, 0xdb, 0x31, 0x99, 0x1e, 0x96, 0xf5, 0x0a, 0xba, 0x0a, 0xb2],
    [0xef, 0x1f, 0xdf, 0xb3, 0xe8, 0x15, 0x66, 0xd2, 0xf9, 0x48, 0xe1, 0xa0, 0x5d, 0x71, 0xe4, 0xdd, 0x48, 0x8e, 0x85, 0x7e, 0x33, 0x5c, 0x3c, 0x7d, 0x9d, 0x72, 0x1c, 0xad, 0x68, 0x5e, 0x35, 0x3f, 0xa9, 0xd7, 0x2c, 0x82, 0xed, 0x03, 0xd6, 0x75, 0xd8, 0xb7, 0x13, 0x33, 0x93, 0x52, 0x03, 0xbe, 0x34, 0x53, 0xea, 0xa1, 0x93, 0xe8, 0x37, 0xf1, 0x22, 0x0c, 0xbe, 0xbc, 0x84, 0xe3, 0xd1, 0x2e],
    [0x4b, 0xea, 0x6b, 0xac, 0xad, 0x47, 0x47, 0x99, 0x9a, 0x3f, 0x41, 0x0c, 0x6c, 0xa9, 0x23, 0x63, 0x7f, 0x15, 0x1c, 0x1f, 0x16, 0x86, 0x10, 0x4a, 0x35, 0x9e, 0x35, 0xd7, 0x80, 0x0f, 0xff, 0xbd, 0xbf, 0xcd, 0x17, 0x47, 0x25, 0x3a, 0xf5, 0xa3, 0xdf, 0xff, 0x00, 0xb7, 0x23, 0x27, 0x1a, 0x16, 0x7a, 0x56, 0xa2, 0x7e, 0xa9, 0xea, 0x63, 0xf5, 0x60, 0x17, 0x58, 0xfd, 0x7c, 0x6c, 0xfe, 0x57],
    [0xae, 0x4f, 0xae, 0xae, 0x1d, 0x3a, 0xd3, 0xd9, 0x6f, 0xa4, 0xc3, 0x3b, 0x7a, 0x30, 0x39, 0xc0, 0x2d, 0x66, 0xc4, 0xf9, 0x51, 0x42, 0xa4, 0x6c, 0x18, 0x7f, 0x9a, 0xb4, 0x9a, 0xf0, 0x8e, 0xc6, 0xcf, 0xfa, 0xa6, 0xb7, 0x1c, 0x9a, 0xb7, 0xb4, 0x0a, 0xf2, 0x1f, 0x66, 0xc2, 0xbe, 0xc6, 0xb6, 0xbf, 0x71, 0xc5, 0x72, 0x36, 0x90, 0x4f, 0x35, 0xfa, 0x68, 0x40, 0x7a, 0x46, 0x64, 0x7d, 0x6e],
    [0xf4, 0xc7, 0x0e, 0x16, 0xee, 0xaa, 0xc5, 0xec, 0x51, 0xac, 0x86, 0xfe, 0xbf, 0x24, 0x09, 0x54, 0x39, 0x9e, 0xc6, 0xc7, 0xe6, 0xbf, 0x87, 0xc9, 0xd3, 0x47, 0x3e, 0x33, 0x19, 0x7a, 0x93, 0xc9, 0x09, 0x92, 0xab, 0xc5, 0x2d, 0x82, 0x2c, 0x37, 0x06, 0x47, 0x69, 0x83, 0x28, 0x4a, 0x05, 0x04, 0x35, 0x17, 0x45, 0x4c, 0xa2, 0x3c, 0x4a, 0xf3, 0x88, 0x86, 0x56, 0x4d, 0x3a, 0x14, 0xd4, 0x93],
    [0x9b, 0x1f, 0x5b, 0x42, 0x4d, 0x93, 0xc9, 0xa7, 0x03, 0xe7, 0xaa, 0x02, 0x0c, 0x6e, 0x41, 0x41, 0x4e, 0xb7, 0xf8, 0x71, 0x9c, 0x36, 0xde, 0x1e, 0x89, 0xb4, 0x44, 0x3b, 0x4d, 0xdb, 0xc4, 0x9a, 0xf4, 0x89, 0x2b, 0xcb, 0x92, 0x9b, 0x06, 0x90, 0x69, 0xd1, 0x8d, 0x2b, 0xd1, 0xa5, 0xc4, 0x2f, 0x36, 0xac, 0xc2, 0x35, 0x59, 0x51, 0xa8, 0xd9, 0xa4, 0x7f, 0x0d, 0xd4, 0xbf, 0x02, 0xe7, 0x1e],
    [0x37, 0x8f, 0x5a, 0x54, 0x16, 0x31, 0x22, 0x9b, 0x94, 0x4c, 0x9a, 0xd8, 0xec, 0x16, 0x5f, 0xde, 0x3a, 0x7d, 0x3a, 0x1b, 0x25, 0x89, 0x42, 0x24, 0x3c, 0xd9, 0x55, 0xb7, 0xe0, 0x0d, 0x09, 0x84, 0x80, 0x0a, 0x44, 0x0b, 0xdb, 0xb2, 0xce, 0xb1, 0x7b, 0x2b, 0x8a, 0x9a, 0xa6, 0x07, 0x9c, 0x54, 0x0e, 0x38, 0xdc, 0x92, 0xcb, 0x1f, 0x2a, 0x60, 0x72, 0x61, 0x44, 0x51, 0x83, 0x23, 0x5a, 0xdb],
    [0xab, 0xbe, 0xde, 0xa6, 0x80, 0x05, 0x6f, 0x52, 0x38, 0x2a, 0xe5, 0x48, 0xb2, 0xe4, 0xf3, 0xf3, 0x89, 0x41, 0xe7, 0x1c, 0xff, 0x8a, 0x78, 0xdb, 0x1f, 0xff, 0xe1, 0x8a, 0x1b, 0x33, 0x61, 0x03, 0x9f, 0xe7, 0x67, 0x02, 0xaf, 0x69, 0x33, 0x4b, 0x7a, 0x1e, 0x6c, 0x30, 0x3b, 0x76, 0x52, 0xf4, 0x36, 0x98, 0xfa, 0xd1, 0x15, 0x3b, 0xb6, 0xc3, 0x74, 0xb4, 0xc7, 0xfb, 0x98, 0x45, 0x9c, 0xed],
    [0x7b, 0xcd, 0x9e, 0xd0, 0xef, 0xc8, 0x89, 0xfb, 0x30, 0x02, 0xc6, 0xcd, 0x63, 0x5a, 0xfe, 0x94, 0xd8, 0xfa, 0x6b, 0xbb, 0xeb, 0xab, 0x07, 0x61, 0x20, 0x01, 0x80, 0x21, 0x14, 0x84, 0x66, 0x79, 0x8a, 0x1d, 0x71, 0xef, 0xea, 0x48, 0xb9, 0xca, 0xef, 0xba, 0xcd, 0x1d, 0x7d, 0x47, 0x6e, 0x98, 0xde, 0xa2, 0x59, 0x4a, 0xc0, 0x6f, 0xd8, 0x5d, 0x6b, 0xca, 0xa4, 0xcd, 0x81, 0xf3, 0x2d, 0x1b],
    [0x37, 0x8e, 0xe7, 0x67, 0xf1, 0x16, 0x31, 0xba, 0xd2, 0x13, 0x80, 0xb0, 0x04, 0x49, 0xb1, 0x7a, 0xcd, 0xa4, 0x3c, 0x32, 0xbc, 0xdf, 0x1d, 0x77, 0xf8, 0x20, 0x12, 0xd4, 0x30, 0x21, 0x9f, 0x9b, 0x5d, 0x80, 0xef, 0x9d, 0x18, 0x91, 0xcc, 0x86, 0xe7, 0x1d, 0xa4, 0xaa, 0x88, 0xe1, 0x28, 0x52, 0xfa, 0xf4, 0x17, 0xd5, 0xd9, 0xb2, 0x1b, 0x99, 0x48, 0xbc, 0x92, 0x4a, 0xf1, 0x1b, 0xd7, 0x20],
];

#[cfg(test)]
fn lps_slow(a: &[u8; 64]) -> [u8; 64] {
    // S: nonlinear bijection per byte.
    let mut s = [0u8; 64];
    for i in 0..64 { s[i] = PI[a[i] as usize]; }
    // P: byte permutation. Arrays here are in RFC order (a_63 first),
    // and P(a_63..a_0) = a_Tau(63)..a_Tau(0).
    let mut p = [0u8; 64];
    for i in 0..64 { p[i] = s[63 - TAU[63 - i]]; }
    // L: eight independent 64-bit linear transformations.
    let mut out = [0u8; 64];
    for chunk in 0..8 {
        let mut bits = [0u8; 8];
        bits.copy_from_slice(&p[chunk * 8..chunk * 8 + 8]);
        let b = u64::from_be_bytes(bits);
        let mut c: u64 = 0;
        for i in 0..64 {
            if (b >> i) & 1 == 1 { c ^= A_MATRIX[63 - i]; }
        }
        out[chunk * 8..chunk * 8 + 8].copy_from_slice(&c.to_be_bytes());
    }
    out
}

/// LPS with precomputed linear-layer tables: LT[j][v] is the L output
/// contribution of byte value v at byte position j of a 64-bit word,
/// derived directly from A_MATRIX. 64 table lookups per LPS keeps
/// PBKDF2-HMAC-Streebog at 210,000 iterations practical.
fn lps(a: &[u8; 64]) -> [u8; 64] {
    static LT: std::sync::OnceLock<[[u64; 256]; 8]> = std::sync::OnceLock::new();
    let lt = LT.get_or_init(|| {
        let mut t = [[0u64; 256]; 8];
        for j in 0..8 {
            for v in 0..256usize {
                let mut c: u64 = 0;
                for bit in 0..8 {
                    if (v >> bit) & 1 == 1 {
                        let i = (7 - j) * 8 + bit;
                        c ^= A_MATRIX[63 - i];
                    }
                }
                t[j][v] = c;
            }
        }
        t
    });
    // S then P.
    let mut p = [0u8; 64];
    for i in 0..64 { p[i] = PI[a[63 - TAU[63 - i]] as usize]; }
    // L per 64-bit word.
    let mut out = [0u8; 64];
    for chunk in 0..8 {
        let mut c: u64 = 0;
        for j in 0..8 { c ^= lt[j][p[chunk * 8 + j] as usize]; }
        out[chunk * 8..chunk * 8 + 8].copy_from_slice(&c.to_be_bytes());
    }
    out
}

fn xor64(a: &[u8; 64], b: &[u8; 64]) -> [u8; 64] {
    let mut o = [0u8; 64];
    for i in 0..64 { o[i] = a[i] ^ b[i]; }
    o
}

/// Add two 512-bit integers in RFC (big-endian) byte order, modulo 2^512.
fn add512(a: &[u8; 64], b: &[u8; 64]) -> [u8; 64] {
    let mut o = [0u8; 64];
    let mut carry: u16 = 0;
    for i in (0..64).rev() {
        let v = a[i] as u16 + b[i] as u16 + carry;
        o[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    o
}

fn add512_small(a: &[u8; 64], v: u64) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[56..].copy_from_slice(&v.to_be_bytes());
    add512(a, &b)
}

/// Compression function g_N(h, m) (RFC 6986 section 8).
fn g_n(h: &[u8; 64], m: &[u8; 64], n: &[u8; 64]) -> [u8; 64] {
    let mut k = lps(&xor64(h, n));
    let mut state = *m;
    for round in 0..12 {
        state = lps(&xor64(&state, &k));
        k = lps(&xor64(&k, &C_CONSTANTS[round]));
    }
    // E(K, m) finishes with X[K[13]]; k now holds K[13].
    let e = xor64(&state, &k);
    xor64(&xor64(&e, h), m)
}

/// Streebog hash (GOST R 34.11-2012). `out_bits` is 256 or 512.
/// Input and output are in ordinary byte order, as in software
/// libraries; internally the RFC 6986 procedure runs in RFC order.
pub fn streebog(data: &[u8], out_bits: usize) -> Vec<u8> {
    assert!(out_bits == 256 || out_bits == 512);
    let mut h = [if out_bits == 256 { 1u8 } else { 0u8 }; 64];
    let mut n = [0u8; 64];
    let mut sigma = [0u8; 64];
    // RFC procedure consumes the message from the end, in RFC byte
    // order (each block reversed relative to ordinary order).
    let mut offset = 0usize;
    while data.len() - offset >= 64 {
        let block = &data[offset..offset + 64];
        let mut m = [0u8; 64];
        for i in 0..64 { m[i] = block[63 - i]; }
        h = g_n(&h, &m, &n);
        n = add512_small(&n, 512);
        sigma = add512(&sigma, &m);
        offset += 64;
    }
    let remaining = data.len() - offset;
    // Final partial block: m = 0...0 || 1 || M (RFC order).
    let mut m = [0u8; 64];
    m[63 - remaining] = 0x01;
    for i in 0..remaining { m[64 - remaining + i] = data[offset + remaining - 1 - i]; }
    h = g_n(&h, &m, &n);
    n = add512_small(&n, (remaining * 8) as u64);
    sigma = add512(&sigma, &m);
    let zero = [0u8; 64];
    h = g_n(&h, &n, &zero);
    h = g_n(&h, &sigma, &zero);
    if out_bits == 256 {
        // MSB_256 in RFC order, returned in ordinary byte order.
        h[..32].iter().rev().copied().collect()
    } else {
        h.iter().rev().copied().collect()
    }
}

/// Streebog-256 digest (32 bytes).
pub fn streebog256(data: &[u8]) -> [u8; 32] {
    let v = streebog(data, 256);
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    o
}

/// HMAC with Streebog-256 (block size 64 bytes).
pub fn hmac_streebog256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&streebog256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    for p in parts { inner.extend_from_slice(p); }
    let inner_hash = streebog256(&inner);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    streebog256(&outer)
}

/// PBKDF2 with HMAC-Streebog-256 as the pseudorandom function.
pub fn pbkdf2_streebog256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut dk = Vec::with_capacity(dk_len);
    let mut block_index: u32 = 1;
    while dk.len() < dk_len {
        let idx = block_index.to_be_bytes();
        let mut u = hmac_streebog256(password, &[salt, &idx]);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_streebog256(password, &[&u]);
            for i in 0..32 { t[i] ^= u[i]; }
        }
        dk.extend_from_slice(&t);
        block_index += 1;
    }
    dk.truncate(dk_len);
    dk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn kuznyechik_rfc7801_encryption_vector() {
        // RFC 7801 section 5.5.
        let key_v = unhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_v);
        let pt_v = unhex("1122334455667700ffeeddccbbaa9988");
        let mut pt = [0u8; 16];
        pt.copy_from_slice(&pt_v);
        assert_eq!(hex(&kuznyechik_encrypt_block(&key, &pt)), "7f679d90bebc24305a468d42b9d4edcd");
    }

    #[test]
    fn kuznyechik_rfc7801_s_r_l_vectors() {
        // RFC 7801 sections 5.1-5.3.
        let mut a = [0u8; 16];
        a.copy_from_slice(&unhex("ffeeddccbbaa99881122334455667700"));
        kuz_s(&mut a);
        assert_eq!(hex(&a), "b66cd8887d38e8d77765aeea0c9a7efc");
        let mut r_in = [0u8; 16];
        r_in.copy_from_slice(&unhex("00000000000000000000000000000100"));
        assert_eq!(hex(&kuz_r(&r_in)), "94000000000000000000000000000001");
        let mut l_in = [0u8; 16];
        l_in.copy_from_slice(&unhex("64a59400000000000000000000000000"));
        assert_eq!(hex(&kuz_l(&l_in)), "d456584dd0e3e84cc3166e4b7fa2890d");
    }

    #[test]
    fn streebog_rfc6986_example1() {
        // RFC 6986 section 10.1, message M1 (63 ASCII bytes), ordinary
        // byte order digests.
        let m1 = b"012345678901234567890123456789012345678901234567890123456789012";
        assert_eq!(m1.len(), 63);
        assert_eq!(
            hex(&streebog(m1, 512)),
            "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa\
             00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48"
        );
        assert_eq!(
            hex(&streebog256(m1)),
            "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"
        );
    }

    #[test]
    fn streebog_rfc6986_example2() {
        // RFC 6986 section 10.2, message M2 (72 bytes), ordinary order.
        let m2 = unhex(
            "d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20\
             f120eceef0ff20f1f2f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb\
             20c8e3eef0e5e2fb",
        );
        assert_eq!(m2.len(), 72);
        assert_eq!(
            hex(&streebog(&m2, 512)),
            "1e88e62226bfca6f9994f1f2d51569e0daf8475a3b0fe61a5300eee46d961376\
             035fe83549ada2b8620fcd7c496ce5b33f0cb9dddc2b6460143b03dabac9fb28"
        );
        assert_eq!(
            hex(&streebog256(&m2)),
            "9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50"
        );
    }

    #[test]
    fn lps_table_matches_slow_definition() {
        let mut a = [0u8; 64];
        for i in 0..64 { a[i] = (i * 37 + 11) as u8; }
        assert_eq!(lps(&a), lps_slow(&a));
        assert_eq!(lps(&[0u8; 64]), lps_slow(&[0u8; 64]));
    }

    #[test]
    fn streebog_empty_message() {
        assert_eq!(
            hex(&streebog256(b"")),
            "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"
        );
        assert_eq!(
            hex(&streebog(b"", 512)),
            "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7\
             362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
        );
    }
}
