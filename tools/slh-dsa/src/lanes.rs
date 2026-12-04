//! Several SHA-256 computations side by side, one per 32-bit lane, for the WebAssembly build. WebAssembly has no SHA
//! instructions, but its 128-bit SIMD runs four independent compressions at once, and the Merkle trees supply
//! independent inputs in bulk: neighbouring leaves, and pairs of nodes on the same level. The build uses eight
//! lanes, two `v128` values side by side: one SHA-256 round is a long chain of dependent operations, and a second,
//! independent chain keeps the processor's vector units busy while the first waits.
//!
//! The lane operations are a trait over the width `W` with implementations for WebAssembly's `v128` and `[v128; 2]`
//! (built with `+simd128`, see `.cargo/config.toml`), and for plain `[u32; W]`, against which the tests check the
//! batched code natively.

use crate::{Adrs, Ctx, Node, N};
use std::array::from_fn;

/// `W` 32-bit words, one per computation.
pub(crate) trait Lanes<const W: usize>: Copy {
    fn splat(x: u32) -> Self;
    fn from_lanes(x: [u32; W]) -> Self;
    fn to_lanes(self) -> [u32; W];
    fn add(self, other: Self) -> Self;
    fn xor(self, other: Self) -> Self;
    fn rotr(self, n: u32) -> Self;
    fn shr(self, n: u32) -> Self;
    /// The bits of `a` where `mask` is set and of `b` elsewhere.
    fn select(a: Self, b: Self, mask: Self) -> Self;
}

impl<const W: usize> Lanes<W> for [u32; W] {
    fn splat(x: u32) -> Self {
        [x; W]
    }
    fn from_lanes(x: [u32; W]) -> Self {
        x
    }
    fn to_lanes(self) -> [u32; W] {
        self
    }
    fn add(self, other: Self) -> Self {
        from_fn(|i| self[i].wrapping_add(other[i]))
    }
    fn xor(self, other: Self) -> Self {
        from_fn(|i| self[i] ^ other[i])
    }
    fn rotr(self, n: u32) -> Self {
        self.map(|x| x.rotate_right(n))
    }
    fn shr(self, n: u32) -> Self {
        self.map(|x| x >> n)
    }
    fn select(a: Self, b: Self, mask: Self) -> Self {
        from_fn(|i| (a[i] & mask[i]) | (b[i] & !mask[i]))
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod simd {
    use super::Lanes;
    use core::arch::wasm32::*;

    impl Lanes<4> for v128 {
        #[inline(always)]
        fn splat(x: u32) -> Self {
            u32x4_splat(x)
        }
        #[inline(always)]
        fn from_lanes(x: [u32; 4]) -> Self {
            u32x4(x[0], x[1], x[2], x[3])
        }
        #[inline(always)]
        fn to_lanes(self) -> [u32; 4] {
            [
                u32x4_extract_lane::<0>(self),
                u32x4_extract_lane::<1>(self),
                u32x4_extract_lane::<2>(self),
                u32x4_extract_lane::<3>(self),
            ]
        }
        #[inline(always)]
        fn add(self, other: Self) -> Self {
            u32x4_add(self, other)
        }
        #[inline(always)]
        fn xor(self, other: Self) -> Self {
            v128_xor(self, other)
        }
        #[inline(always)]
        fn rotr(self, n: u32) -> Self {
            v128_or(u32x4_shr(self, n), u32x4_shl(self, 32 - n))
        }
        #[inline(always)]
        fn shr(self, n: u32) -> Self {
            u32x4_shr(self, n)
        }
        #[inline(always)]
        fn select(a: Self, b: Self, mask: Self) -> Self {
            v128_bitselect(a, b, mask)
        }
    }

    /// Eight lanes: two independent groups of four, for instruction-level parallelism.
    impl Lanes<8> for [v128; 2] {
        #[inline(always)]
        fn splat(x: u32) -> Self {
            [u32x4_splat(x); 2]
        }
        #[inline(always)]
        fn from_lanes(x: [u32; 8]) -> Self {
            [u32x4(x[0], x[1], x[2], x[3]), u32x4(x[4], x[5], x[6], x[7])]
        }
        #[inline(always)]
        fn to_lanes(self) -> [u32; 8] {
            let [a, b] = [Lanes::<4>::to_lanes(self[0]), Lanes::<4>::to_lanes(self[1])];
            [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
        }
        #[inline(always)]
        fn add(self, other: Self) -> Self {
            [u32x4_add(self[0], other[0]), u32x4_add(self[1], other[1])]
        }
        #[inline(always)]
        fn xor(self, other: Self) -> Self {
            [v128_xor(self[0], other[0]), v128_xor(self[1], other[1])]
        }
        #[inline(always)]
        fn rotr(self, n: u32) -> Self {
            [Lanes::<4>::rotr(self[0], n), Lanes::<4>::rotr(self[1], n)]
        }
        #[inline(always)]
        fn shr(self, n: u32) -> Self {
            [u32x4_shr(self[0], n), u32x4_shr(self[1], n)]
        }
        #[inline(always)]
        fn select(a: Self, b: Self, mask: Self) -> Self {
            [
                v128_bitselect(a[0], b[0], mask[0]),
                v128_bitselect(a[1], b[1], mask[1]),
            ]
        }
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline(always)]
fn big_sigma0<L: Lanes<W>, const W: usize>(x: L) -> L {
    x.rotr(2).xor(x.rotr(13)).xor(x.rotr(22))
}

#[inline(always)]
fn big_sigma1<L: Lanes<W>, const W: usize>(x: L) -> L {
    x.rotr(6).xor(x.rotr(11)).xor(x.rotr(25))
}

/// Word t >= 16 of the message schedule, written over word t - 16 in the 16-word window.
#[inline(always)]
fn schedule<L: Lanes<W>, const W: usize>(w: &mut [L; 16], t: usize) -> L {
    let (w15, w2) = (w[(t + 1) & 15], w[(t + 14) & 15]);
    let s0 = w15.rotr(7).xor(w15.rotr(18)).xor(w15.shr(3));
    let s1 = w2.rotr(17).xor(w2.rotr(19)).xor(w2.shr(10));
    let next = w[t & 15].add(s0).add(w[(t + 9) & 15]).add(s1);
    w[t & 15] = next;
    next
}

/// The SHA-256 compression function on `W` states, each with its own block: `w[j]` holds word j of each. The
/// rounds are unrolled eight at a time so that the working variables trade roles instead of moving.
pub(crate) fn compress_lanes<L: Lanes<W>, const W: usize>(state: &mut [L; 8], w: &mut [L; 16]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $t:expr, $word:expr) => {{
            let t1 = $h
                .add(big_sigma1::<L, W>($e))
                .add(L::select($f, $g, $e))
                .add(L::splat(K[$t]))
                .add($word);
            let t2 = big_sigma0::<L, W>($a).add(L::select($b, $a, $a.xor($c)));
            $d = $d.add(t1);
            $h = t1.add(t2);
        }};
    }
    macro_rules! eight {
        ($i:expr, $word:expr) => {{
            let i = $i;
            round!(a, b, c, d, e, f, g, h, i, $word(i));
            round!(h, a, b, c, d, e, f, g, i + 1, $word(i + 1));
            round!(g, h, a, b, c, d, e, f, i + 2, $word(i + 2));
            round!(f, g, h, a, b, c, d, e, i + 3, $word(i + 3));
            round!(e, f, g, h, a, b, c, d, i + 4, $word(i + 4));
            round!(d, e, f, g, h, a, b, c, i + 5, $word(i + 5));
            round!(c, d, e, f, g, h, a, b, i + 6, $word(i + 6));
            round!(b, c, d, e, f, g, h, a, i + 7, $word(i + 7));
        }};
    }
    for i in (0..16).step_by(8) {
        eight!(i, |t: usize| w[t]);
    }
    for i in (16..64).step_by(8) {
        eight!(i, |t: usize| schedule::<L, W>(w, t));
    }
    for (word, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.add(add);
    }
}

/// [`Ctx::thash`] for `W` inputs of the same length: Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || parts)).
pub(crate) fn thash_lanes<L: Lanes<W>, const W: usize>(
    ctx: &Ctx,
    adrs: &[Adrs; W],
    parts: [&[&[u8]]; W],
) -> [Node; W] {
    let body = 22 + parts[0].iter().map(|part| part.len()).sum::<usize>();
    debug_assert!(parts
        .iter()
        .all(|lane| 22 + lane.iter().map(|part| part.len()).sum::<usize>() == body));
    let blocks = (body + 9).div_ceil(64);
    let bit_len = ((64 + body) as u64 * 8).to_be_bytes();
    let mut single = [[0u8; 64]; W];
    let mut long: [Vec<u8>; W] = from_fn(|_| Vec::new());
    for lane in 0..W {
        let message: &mut [u8] = if blocks == 1 {
            &mut single[lane]
        } else {
            long[lane].resize(blocks * 64, 0);
            &mut long[lane]
        };
        message[..22].copy_from_slice(&adrs[lane].compressed());
        let mut pos = 22;
        for part in parts[lane] {
            message[pos..pos + part.len()].copy_from_slice(part);
            pos += part.len();
        }
        message[pos] = 0x80;
        message[blocks * 64 - 8..].copy_from_slice(&bit_len);
    }
    let mut state = ctx.state.map(L::splat);
    let mut words = [[0u32; 16]; W];
    for block in 0..blocks {
        for (lane, lane_words) in words.iter_mut().enumerate() {
            let message: &[u8] = if blocks == 1 {
                &single[lane]
            } else {
                &long[lane][64 * block..64 * block + 64]
            };
            for (word, chunk) in lane_words.iter_mut().zip(message.chunks_exact(4)) {
                *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
        }
        let mut w: [L; 16] = from_fn(|j| L::from_lanes(from_fn(|lane| words[lane][j])));
        compress_lanes::<L, W>(&mut state, &mut w);
    }
    let words: [[u32; W]; N / 4] = from_fn(|i| state[i].to_lanes());
    from_fn(|lane| {
        let mut out = [0u8; N];
        for (i, word) in words.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word[lane].to_be_bytes());
        }
        out
    })
}

/// Fills `out` `W` entries at a time with `many`, and the rest one at a time with `one`.
pub(crate) fn in_groups<const W: usize>(
    out: &mut [Node],
    one: impl Fn(usize) -> Node,
    many: impl Fn(usize) -> [Node; W],
) {
    let whole = out.len() / W * W;
    for j in (0..whole).step_by(W) {
        out[j..j + W].copy_from_slice(&many(j));
    }
    for (j, slot) in out.iter_mut().enumerate().skip(whole) {
        *slot = one(j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compress, Adrs, Ctx};

    /// Deterministic test bytes.
    fn bytes(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31) ^ seed.wrapping_mul(97))
            .collect()
    }

    #[test]
    fn four_lanes_compress_like_four_scalar_compressions() {
        let states: [[u32; 8]; 4] =
            from_fn(|lane| from_fn(|i| 0x0123_4567u32.wrapping_mul((lane * 8 + i + 1) as u32)));
        let blocks: [[u8; 64]; 4] = from_fn(|lane| bytes(lane as u8, 64).try_into().unwrap());
        let mut lanes: [[u32; 4]; 8] = from_fn(|i| from_fn(|lane| states[lane][i]));
        let mut w: [[u32; 4]; 16] = from_fn(|j| {
            from_fn(|lane| u32::from_be_bytes(blocks[lane][4 * j..4 * j + 4].try_into().unwrap()))
        });
        compress_lanes::<[u32; 4], 4>(&mut lanes, &mut w);
        for lane in 0..4 {
            let mut expected = states[lane];
            compress(&mut expected, &blocks[lane]);
            assert_eq!(lanes.map(|word| word[lane]), expected, "lane {lane}");
        }
    }

    #[test]
    fn four_lanes_tweak_like_thash_for_one_and_many_blocks() {
        let ctx = Ctx::new(&[7u8; N]);
        let adrs: [Adrs; 4] = from_fn(|lane| Adrs {
            layer: lane as u32,
            tree: 3,
            kind: 2,
            keypair: 100 + lane as u32,
            height: 5,
            index: 1000 * lane as u32,
        });
        for len in [16, 32, 33, 1088] {
            let data: [Vec<u8>; 4] = from_fn(|lane| bytes(10 + lane as u8, len));
            let parts: [[&[u8]; 1]; 4] = from_fn(|lane| [&data[lane][..]]);
            let got = thash_lanes::<[u32; 4], 4>(&ctx, &adrs, from_fn(|lane| &parts[lane][..]));
            for lane in 0..4 {
                assert_eq!(
                    got[lane],
                    ctx.thash(&adrs[lane], &[&data[lane]]),
                    "length {len}, lane {lane}"
                );
            }
        }
    }
}
