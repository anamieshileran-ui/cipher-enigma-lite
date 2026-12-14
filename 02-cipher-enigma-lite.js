'use strict';

/**
 * @file 02-cipher-enigma-lite.js
 * @description A small multi-rotor substitution cipher inspired by the
 * Enigma machine: three seeded rotor wirings step like an odometer, pass
 * through a reflector, then return through inverse rotors. Encoding and
 * decoding are exact inverses when the same starting offsets are used.
 * Run with `node 20-unique-codes/02-cipher-enigma-lite.js`.
 */

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

/**
 * Build a deterministic permutation of 0..25 with a seeded Fisher-Yates shuffle.
 * @param {number} seed - Seed controlling the shuffle.
 * @returns {number[]} Wiring array where index i maps to wiring[i].
 */
function seededPermutation(seed) {
  const wiring = Array.from({ length: 26 }, (_, i) => i);
  let state = seed >>> 0;
  const rand = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
  for (let i = 25; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [wiring[i], wiring[j]] = [wiring[j], wiring[i]];
  }
  return wiring;
}

/**
 * Invert a permutation.
 * @param {number[]} wiring - Permutation of 0..25.
 * @returns {number[]} Inverse permutation.
 */
function invertPermutation(wiring) {
  const inverse = new Array(26);
  wiring.forEach((value, index) => { inverse[value] = index; });
  return inverse;
}

/**
 * Create the three fixed rotors used by this cipher.
 * @returns {Array<{wiring: number[], inverse: number[]}>} Rotor wirings and inverses.
 */
function createRotors() {
  return [1234567, 7654321, 42].map((seed) => {
    const wiring = seededPermutation(seed);
    return { wiring, inverse: invertPermutation(wiring) };
  });
}

const ROTORS = createRotors();

/**
 * Advance rotor offsets like an odometer: rotor 0 steps every letter,
 * rotor 1 steps when rotor 0 wraps, rotor 2 when rotor 1 wraps.
 * @param {number[]} offsets - Mutable [o0, o1, o2] offset state.
 * @returns {void}
 */
function stepRotors(offsets) {
  offsets[0] += 1;
  if (offsets[0] === 26) {
    offsets[0] = 0;
    offsets[1] += 1;
    if (offsets[1] === 26) {
      offsets[1] = 0;
      offsets[2] = (offsets[2] + 1) % 26;
    }
  }
}

/**
 * Pass a letter index forward through one rotor at its current offset.
 * @param {{wiring: number[]}} rotor - Rotor wiring.
 * @param {number} index - Letter index 0..25.
 * @param {number} offset - Current rotor offset 0..25.
 * @returns {number} Output letter index.
 */
function rotorForward(rotor, index, offset) {
  return (rotor.wiring[(index + offset) % 26] - offset + 26) % 26;
}

/**
 * Pass a letter index backward (inverse) through one rotor at its offset.
 * @param {{inverse: number[]}} rotor - Rotor with inverse wiring.
 * @param {number} index - Letter index 0..25.
 * @param {number} offset - Current rotor offset 0..25.
 * @returns {number} Output letter index.
 */
function rotorBackward(rotor, index, offset) {
  return (rotor.inverse[(index + offset) % 26] - offset + 26) % 26;
}

/**
 * Validate starting offsets.
 * @param {number[]} offsets - Three offsets, each an integer 0..25.
 * @returns {number[]} Defensive copy of the offsets.
 */
function validateOffsets(offsets) {
  if (!Array.isArray(offsets) || offsets.length !== 3
    || offsets.some((o) => !Number.isInteger(o) || o < 0 || o > 25)) {
    throw new RangeError('offsets must be three integers in [0, 25]');
  }
  return [...offsets];
}

/**
 * Shared encode/decode engine. Characters outside A-Z/a-z pass through
 * unchanged and do not step the rotors; letter case is preserved.
 * @param {string} text - Plaintext (encode) or ciphertext (decode).
 * @param {number[]} startOffsets - Initial rotor offsets, e.g. [0, 0, 0].
 * @param {'encode'|'decode'} mode - Direction of travel through the rotors.
 * @returns {string} Transformed text.
 */
function transform(text, startOffsets, mode) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  const offsets = validateOffsets(startOffsets);
  let output = '';
  for (const ch of text) {
    const isUpper = ch >= 'A' && ch <= 'Z';
    const isLower = ch >= 'a' && ch <= 'z';
    if (!isUpper && !isLower) { output += ch; continue; }
    let index = ALPHABET.indexOf(ch.toUpperCase());
    if (mode === 'encode') {
      for (let r = 0; r < 3; r++) index = rotorForward(ROTORS[r], index, offsets[r]);
      index = 25 - index; // reflector
      for (let r = 2; r >= 0; r--) index = rotorBackward(ROTORS[r], index, offsets[r]);
    } else {
      for (let r = 0; r < 3; r++) index = rotorForward(ROTORS[r], index, offsets[r]);
      index = 25 - index; // reflector is its own inverse
      for (let r = 2; r >= 0; r--) index = rotorBackward(ROTORS[r], index, offsets[r]);
    }
    const letter = ALPHABET[index];
    output += isLower ? letter.toLowerCase() : letter;
    stepRotors(offsets);
  }
  return output;
}

/**
 * Encode text with the rotor cipher.
 * @param {string} text - Plaintext.
 * @param {number[]} [startOffsets=[0,0,0]] - Initial rotor offsets.
 * @returns {string} Ciphertext.
 */
function encode(text, startOffsets = [0, 0, 0]) {
  return transform(text, startOffsets, 'encode');
}

/**
 * Decode text produced by {@link encode} with identical starting offsets.
 * @param {string} text - Ciphertext.
 * @param {number[]} [startOffsets=[0,0,0]] - Initial rotor offsets.
 * @returns {string} Recovered plaintext.
 */
function decode(text, startOffsets = [0, 0, 0]) {
  return transform(text, startOffsets, 'decode');
}

/**
 * Demo entry point printed when run directly with Node.js.
 * @returns {void}
 */
function main() {
  const plain = 'Meet me at the old lighthouse at midnight!';
  const offsets = [3, 11, 7];
  const cipher = encode(plain, offsets);
  const recovered = decode(cipher, offsets);
  console.log('Plaintext :', plain);
  console.log('Ciphertext:', cipher);
  console.log('Recovered :', recovered);
  console.log('Round-trip OK:', recovered === plain);
  console.log('Wrong offsets decode as:', decode(cipher, [0, 0, 0]));
}

if (require.main === module) main();

module.exports = { ALPHABET, createRotors, encode, decode };
