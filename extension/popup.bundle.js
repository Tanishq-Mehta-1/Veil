"use strict";
(() => {
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __esm = (fn, res, err) => function __init() {
    if (err) throw err[0];
    try {
      return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
    } catch (e) {
      throw err = [e], e;
    }
  };
  var __commonJS = (cb, mod) => function __require() {
    try {
      return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
    } catch (e) {
      throw mod = 0, e;
    }
  };

  // node_modules/@noble/ciphers/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber(length, "length");
    const bytes = isBytes(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function u32(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  function overlapBytes(a, b) {
    if (!a.byteLength || !b.byteLength)
      return false;
    return a.buffer === b.buffer && // best we can do, may fail with an obscure Proxy
    a.byteOffset < b.byteOffset + b.byteLength && // a starts before b end
    b.byteOffset < a.byteOffset + a.byteLength;
  }
  function equalBytes(a, b) {
    a = abytes(a);
    b = abytes(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function _checkExtraAAD(args, withAAD, start = 0) {
    for (let i = start; i < args.length; i++) {
      if (isBytes(args[i]))
        throw new TypeError(withAAD ? "AAD expected as a single argument" : "AAD not supported");
    }
  }
  function _consumeEncryption(consumed) {
    if (!consumed)
      return true;
    const error = new Error("cannot encrypt() twice with same key + nonce");
    Object.defineProperty(error, "code", { value: "ERR_CIPHER_ENCRYPT_TWICE" });
    throw error;
  }
  function getOutput(expectedLength, out, onlyAligned = true) {
    anumber(expectedLength, "expectedLength");
    abool(onlyAligned, "onlyAligned");
    if (out === void 0)
      return new Uint8Array(expectedLength);
    abytes(out, expectedLength, "output");
    if (onlyAligned && !isAligned32(out))
      throw new Error("invalid output, must be aligned");
    return out;
  }
  function isAligned32(bytes) {
    return bytes.byteOffset % 4 === 0;
  }
  function copyBytes(bytes) {
    abytes(bytes);
    const res = new Uint8Array(bytes.length);
    res.set(bytes);
    return res;
  }
  var atitle, isLE, swap32IfBE, wrapCipher;
  var init_utils = __esm({
    "node_modules/@noble/ciphers/utils.js"() {
      atitle = (title) => title ? `"${title}" ` : "";
      isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
      swap32IfBE = isLE ? (u) => u : byteSwap32;
      wrapCipher = /* @__NO_SIDE_EFFECTS__ */ (params, constructor) => {
        function wrappedCipher(key, ...args) {
          abytes(key, void 0, "key");
          if (params.nonceLength !== void 0) {
            const nonce = args[0];
            abytes(nonce, params.varSizeNonce ? void 0 : params.nonceLength, "nonce");
            args[0] = copyBytes(nonce);
          }
          const tagl = params.tagLength;
          const aadStart = params.nonceLength !== void 0 ? 1 : 0;
          if (!params.withAAD)
            _checkExtraAAD(args, false, aadStart);
          if (params.withAAD && args[aadStart] !== void 0)
            abytes(args[aadStart], void 0, "AAD");
          const cipher = constructor(key, ...args);
          const checkOutput = (fnLength, output) => {
            if (output !== void 0) {
              if (fnLength !== 2)
                throw new TypeError("cipher output not supported");
              abytes(output, void 0, "output");
            }
          };
          let consumed = false;
          const wrCipher = {
            encrypt(data, output) {
              consumed = _consumeEncryption(consumed);
              abytes(data, void 0, "data");
              checkOutput(cipher.encrypt.length, output);
              return cipher.encrypt(data, output);
            },
            decrypt(data, output) {
              abytes(data, void 0, "data");
              if (tagl && data.length < tagl)
                throw new Error('"ciphertext" expected length >= tagLength=' + tagl);
              checkOutput(cipher.decrypt.length, output);
              return cipher.decrypt(data, output);
            }
          };
          return wrCipher;
        }
        Object.assign(wrappedCipher, params);
        return wrappedCipher;
      };
    }
  });

  // node_modules/@noble/ciphers/_arx.js
  function rotl(a, b) {
    return a << b | a >>> 32 - b;
  }
  function _getPoly1305Output(length, output, key, nonce, AAD) {
    const out = getOutput(length, output, false);
    if (output && (overlapBytes(out, key) || overlapBytes(out, nonce)))
      throw new RangeError("output overlapping key or nonce is not supported");
    if (output && AAD && overlapBytes(out, AAD))
      throw new RangeError("output overlapping AAD is not supported");
    return out;
  }
  var init_arx = __esm({
    "node_modules/@noble/ciphers/_arx.js"() {
      init_utils();
    }
  });

  // node_modules/@noble/ciphers/_poly1305.js
  function polyCarryFold(st, off) {
    let c = 0;
    for (let i = 0; i < 5; i++) {
      const v = st[off + i] + c;
      c = Math.floor(v * INV_22);
      st[off + i] = v - c * TWO_22;
    }
    let h5 = st[off + 5] + c;
    c = Math.floor(h5 / 1048576);
    st[off + 5] = h5 - c * 1048576;
    let h0 = st[off] + c * 5;
    c = Math.floor(h0 * INV_22);
    st[off] = h0 - c * TWO_22;
    for (let i = 1; i < 5; i++) {
      const v = st[off + i] + c;
      c = v >>> 22;
      st[off + i] = v & 4194303;
    }
    h5 = st[off + 5] + c;
    c = h5 >>> 20;
    st[off + 5] = h5 & 1048575;
    h0 = st[off] + c * 5;
    c = h0 >>> 22;
    st[off] = h0 & 4194303;
    st[off + 1] += c;
  }
  function _polyInitR2(st) {
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    st[12] = r0 * r0 + r1 * s5 + r2 * s4 + r3 * s3 + r4 * s2 + r5 * s1;
    st[13] = r0 * r1 + r1 * r0 + r2 * s5 + r3 * s4 + r4 * s3 + r5 * s2;
    st[14] = r0 * r2 + r1 * r1 + r2 * r0 + r3 * s5 + r4 * s4 + r5 * s3;
    st[15] = r0 * r3 + r1 * r2 + r2 * r1 + r3 * r0 + r4 * s5 + r5 * s4;
    st[16] = r0 * r4 + r1 * r3 + r2 * r2 + r3 * r1 + r4 * r0 + r5 * s5;
    st[17] = r0 * r5 + r1 * r4 + r2 * r3 + r3 * r2 + r4 * r1 + r5 * r0;
    polyCarryFold(st, 12);
  }
  function _polyBlocks2Way(st, m32, n32) {
    let h0 = st[0];
    let h1 = st[1];
    let h2 = st[2];
    let h3 = st[3];
    let h4 = st[4];
    let h5 = st[5];
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const q0 = st[12];
    const q1 = st[13];
    const q2 = st[14];
    const q3 = st[15];
    const q4 = st[16];
    const q5 = st[17];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    const p1 = 20 * q1;
    const p2 = 20 * q2;
    const p3 = 20 * q3;
    const p4 = 20 * q4;
    const p5 = 20 * q5;
    for (let i = 0; i < n32; i += 8) {
      const a0 = m32[i];
      const a1 = m32[i + 1];
      const a2 = m32[i + 2];
      const a3 = m32[i + 3];
      const b0 = m32[i + 4];
      const b1 = m32[i + 5];
      const b2 = m32[i + 6];
      const b3 = m32[i + 7];
      h0 += a0 & 4194303;
      h1 += (a0 >>> 22 | a1 << 10) & 4194303;
      h2 += (a1 >>> 12 | a2 << 20) & 4194303;
      h3 += a2 >>> 2 & 4194303;
      h4 += (a2 >>> 24 | a3 << 8) & 4194303;
      h5 += a3 >>> 14 | 262144;
      const m0 = b0 & 4194303;
      const m1 = (b0 >>> 22 | b1 << 10) & 4194303;
      const m2 = (b1 >>> 12 | b2 << 20) & 4194303;
      const m3 = b2 >>> 2 & 4194303;
      const m4 = (b2 >>> 24 | b3 << 8) & 4194303;
      const m5 = b3 >>> 14 | 262144;
      const d0 = h0 * q0 + h1 * p5 + h2 * p4 + h3 * p3 + h4 * p2 + h5 * p1 + m0 * r0 + m1 * s5 + m2 * s4 + m3 * s3 + m4 * s2 + m5 * s1;
      const d1 = h0 * q1 + h1 * q0 + h2 * p5 + h3 * p4 + h4 * p3 + h5 * p2 + m0 * r1 + m1 * r0 + m2 * s5 + m3 * s4 + m4 * s3 + m5 * s2;
      const d2 = h0 * q2 + h1 * q1 + h2 * q0 + h3 * p5 + h4 * p4 + h5 * p3 + m0 * r2 + m1 * r1 + m2 * r0 + m3 * s5 + m4 * s4 + m5 * s3;
      const d3 = h0 * q3 + h1 * q2 + h2 * q1 + h3 * q0 + h4 * p5 + h5 * p4 + m0 * r3 + m1 * r2 + m2 * r1 + m3 * r0 + m4 * s5 + m5 * s4;
      const d4 = h0 * q4 + h1 * q3 + h2 * q2 + h3 * q1 + h4 * q0 + h5 * p5 + m0 * r4 + m1 * r3 + m2 * r2 + m3 * r1 + m4 * r0 + m5 * s5;
      const d5 = h0 * q5 + h1 * q4 + h2 * q3 + h3 * q2 + h4 * q1 + h5 * q0 + m0 * r5 + m1 * r4 + m2 * r3 + m3 * r2 + m4 * r1 + m5 * r0;
      const c0 = d0 * INV_22 | 0;
      const c1 = d1 * INV_22 | 0;
      const c2 = d2 * INV_22 | 0;
      const c3 = d3 * INV_22 | 0;
      const c4 = d4 * INV_22 | 0;
      const c5 = d5 * INV_22 | 0;
      const t0 = (d0 & 4194303) + c5 * 20;
      const t1 = (d1 & 4194303) + c0;
      const t2 = (d2 & 4194303) + c1;
      const t3 = (d3 & 4194303) + c2;
      const t4 = (d4 & 4194303) + c3;
      const t5 = (d5 & 4194303) + c4;
      h0 = (t0 & 4194303) + (t5 >>> 22) * 20;
      h1 = (t1 & 4194303) + (t0 >>> 22);
      h2 = (t2 & 4194303) + (t1 >>> 22);
      h3 = (t3 & 4194303) + (t2 >>> 22);
      h4 = (t4 & 4194303) + (t3 >>> 22);
      h5 = (t5 & 4194303) + (t4 >>> 22);
    }
    st[0] = h0;
    st[1] = h1;
    st[2] = h2;
    st[3] = h3;
    st[4] = h4;
    st[5] = h5;
  }
  function _polyStep1(st, w0, w1, w2, w3, hibit = 262144) {
    const r0 = st[6];
    const r1 = st[7];
    const r2 = st[8];
    const r3 = st[9];
    const r4 = st[10];
    const r5 = st[11];
    const s1 = 20 * r1;
    const s2 = 20 * r2;
    const s3 = 20 * r3;
    const s4 = 20 * r4;
    const s5 = 20 * r5;
    const h0 = st[0] + (w0 & 4194303);
    const h1 = st[1] + ((w0 >>> 22 | w1 << 10) & 4194303);
    const h2 = st[2] + ((w1 >>> 12 | w2 << 20) & 4194303);
    const h3 = st[3] + (w2 >>> 2 & 4194303);
    const h4 = st[4] + ((w2 >>> 24 | w3 << 8) & 4194303);
    const h5 = st[5] + (w3 >>> 14 | hibit);
    const d0 = h0 * r0 + h1 * s5 + h2 * s4 + h3 * s3 + h4 * s2 + h5 * s1;
    const d1 = h0 * r1 + h1 * r0 + h2 * s5 + h3 * s4 + h4 * s3 + h5 * s2;
    const d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s5 + h4 * s4 + h5 * s3;
    const d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s5 + h5 * s4;
    const d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * s5;
    const d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0;
    const c0 = d0 * INV_22 | 0;
    const c1 = d1 * INV_22 | 0;
    const c2 = d2 * INV_22 | 0;
    const c3 = d3 * INV_22 | 0;
    const c4 = d4 * INV_22 | 0;
    const c5 = d5 * INV_22 | 0;
    const t0 = (d0 & 4194303) + c5 * 20;
    const t1 = (d1 & 4194303) + c0;
    const t2 = (d2 & 4194303) + c1;
    const t3 = (d3 & 4194303) + c2;
    const t4 = (d4 & 4194303) + c3;
    const t5 = (d5 & 4194303) + c4;
    st[0] = (t0 & 4194303) + (t5 >>> 22) * 20;
    st[1] = (t1 & 4194303) + (t0 >>> 22);
    st[2] = (t2 & 4194303) + (t1 >>> 22);
    st[3] = (t3 & 4194303) + (t2 >>> 22);
    st[4] = (t4 & 4194303) + (t3 >>> 22);
    st[5] = (t5 & 4194303) + (t4 >>> 22);
  }
  function _polyInitKey(st, k0, k1, k2, k3, wantR2) {
    k0 &= 268435455;
    k1 &= 268435452;
    k2 &= 268435452;
    k3 &= 268435452;
    st.fill(0, 0, 6);
    st[6] = k0 & 4194303;
    st[7] = (k0 >>> 22 | k1 << 10) & 4194303;
    st[8] = (k1 >>> 12 | k2 << 20) & 4194303;
    st[9] = k2 >>> 2 & 4194303;
    st[10] = (k2 >>> 24 | k3 << 8) & 4194303;
    st[11] = k3 >>> 14;
    if (wantR2)
      _polyInitR2(st);
  }
  function _polyFinalize(st, pad, out, off) {
    polyCarryFold(st, 0);
    let h0 = st[0];
    let h1 = st[1];
    let h2 = st[2];
    let h3 = st[3];
    let h4 = st[4];
    let h5 = st[5];
    let g0 = h0 + 5;
    let c = g0 >>> 22;
    g0 &= 4194303;
    let g1 = h1 + c;
    c = g1 >>> 22;
    g1 &= 4194303;
    let g2 = h2 + c;
    c = g2 >>> 22;
    g2 &= 4194303;
    let g3 = h3 + c;
    c = g3 >>> 22;
    g3 &= 4194303;
    let g4 = h4 + c;
    c = g4 >>> 22;
    g4 &= 4194303;
    let g5 = h5 + c;
    c = g5 >>> 20;
    g5 &= 1048575;
    const mask = -c;
    const nmask = ~mask;
    h0 = h0 & nmask | g0 & mask;
    h1 = h1 & nmask | g1 & mask;
    h2 = h2 & nmask | g2 & mask;
    h3 = h3 & nmask | g3 & mask;
    h4 = h4 & nmask | g4 & mask;
    h5 = h5 & nmask | g5 & mask;
    let f = 0;
    for (let i = 0; i < 4; i++) {
      const oi = i === 0 ? (h0 | h1 << 22) >>> 0 : i === 1 ? (h1 >>> 10 | h2 << 12) >>> 0 : i === 2 ? (h2 >>> 20 | h3 << 2 | h4 << 24) >>> 0 : (h4 >>> 8 | h5 << 14) >>> 0;
      f = oi + pad[i] + Math.floor(f * INV_32);
      const w = f | 0;
      out[off + i * 4] = w;
      out[off + i * 4 + 1] = w >>> 8;
      out[off + i * 4 + 2] = w >>> 16;
      out[off + i * 4 + 3] = w >>> 24;
    }
  }
  var TWO_22, INV_22, INV_32;
  var init_poly1305 = __esm({
    "node_modules/@noble/ciphers/_poly1305.js"() {
      TWO_22 = 4194304;
      INV_22 = 1 / 4194304;
      INV_32 = 1 / 4294967296;
    }
  });

  // node_modules/@noble/ciphers/chacha.js
  function chachaCore(s, k, n, out, cnt, rounds = 20) {
    let y00 = s[0], y01 = s[1], y02 = s[2], y03 = s[3], y04 = k[0], y05 = k[1], y06 = k[2], y07 = k[3], y08 = k[4], y09 = k[5], y10 = k[6], y11 = k[7], y12 = cnt, y13 = n[0], y14 = n[1], y15 = n[2];
    let x00 = y00, x01 = y01, x02 = y02, x03 = y03, x04 = y04, x05 = y05, x06 = y06, x07 = y07, x08 = y08, x09 = y09, x10 = y10, x11 = y11, x12 = y12, x13 = y13, x14 = y14, x15 = y15;
    for (let r = 0; r < rounds; r += 2) {
      x00 = x00 + x04 | 0;
      x12 = rotl(x12 ^ x00, 16);
      x08 = x08 + x12 | 0;
      x04 = rotl(x04 ^ x08, 12);
      x00 = x00 + x04 | 0;
      x12 = rotl(x12 ^ x00, 8);
      x08 = x08 + x12 | 0;
      x04 = rotl(x04 ^ x08, 7);
      x01 = x01 + x05 | 0;
      x13 = rotl(x13 ^ x01, 16);
      x09 = x09 + x13 | 0;
      x05 = rotl(x05 ^ x09, 12);
      x01 = x01 + x05 | 0;
      x13 = rotl(x13 ^ x01, 8);
      x09 = x09 + x13 | 0;
      x05 = rotl(x05 ^ x09, 7);
      x02 = x02 + x06 | 0;
      x14 = rotl(x14 ^ x02, 16);
      x10 = x10 + x14 | 0;
      x06 = rotl(x06 ^ x10, 12);
      x02 = x02 + x06 | 0;
      x14 = rotl(x14 ^ x02, 8);
      x10 = x10 + x14 | 0;
      x06 = rotl(x06 ^ x10, 7);
      x03 = x03 + x07 | 0;
      x15 = rotl(x15 ^ x03, 16);
      x11 = x11 + x15 | 0;
      x07 = rotl(x07 ^ x11, 12);
      x03 = x03 + x07 | 0;
      x15 = rotl(x15 ^ x03, 8);
      x11 = x11 + x15 | 0;
      x07 = rotl(x07 ^ x11, 7);
      x00 = x00 + x05 | 0;
      x15 = rotl(x15 ^ x00, 16);
      x10 = x10 + x15 | 0;
      x05 = rotl(x05 ^ x10, 12);
      x00 = x00 + x05 | 0;
      x15 = rotl(x15 ^ x00, 8);
      x10 = x10 + x15 | 0;
      x05 = rotl(x05 ^ x10, 7);
      x01 = x01 + x06 | 0;
      x12 = rotl(x12 ^ x01, 16);
      x11 = x11 + x12 | 0;
      x06 = rotl(x06 ^ x11, 12);
      x01 = x01 + x06 | 0;
      x12 = rotl(x12 ^ x01, 8);
      x11 = x11 + x12 | 0;
      x06 = rotl(x06 ^ x11, 7);
      x02 = x02 + x07 | 0;
      x13 = rotl(x13 ^ x02, 16);
      x08 = x08 + x13 | 0;
      x07 = rotl(x07 ^ x08, 12);
      x02 = x02 + x07 | 0;
      x13 = rotl(x13 ^ x02, 8);
      x08 = x08 + x13 | 0;
      x07 = rotl(x07 ^ x08, 7);
      x03 = x03 + x04 | 0;
      x14 = rotl(x14 ^ x03, 16);
      x09 = x09 + x14 | 0;
      x04 = rotl(x04 ^ x09, 12);
      x03 = x03 + x04 | 0;
      x14 = rotl(x14 ^ x03, 8);
      x09 = x09 + x14 | 0;
      x04 = rotl(x04 ^ x09, 7);
    }
    let oi = 0;
    out[oi++] = y00 + x00 | 0;
    out[oi++] = y01 + x01 | 0;
    out[oi++] = y02 + x02 | 0;
    out[oi++] = y03 + x03 | 0;
    out[oi++] = y04 + x04 | 0;
    out[oi++] = y05 + x05 | 0;
    out[oi++] = y06 + x06 | 0;
    out[oi++] = y07 + x07 | 0;
    out[oi++] = y08 + x08 | 0;
    out[oi++] = y09 + x09 | 0;
    out[oi++] = y10 + x10 | 0;
    out[oi++] = y11 + x11 | 0;
    out[oi++] = y12 + x12 | 0;
    out[oi++] = y13 + x13 | 0;
    out[oi++] = y14 + x14 | 0;
    out[oi++] = y15 + x15 | 0;
  }
  function i32le(b, i) {
    return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
  }
  function checkAeadLength(len) {
    if (len > MAX_AEAD_LENGTH)
      throw new Error("arx: counter overflow");
  }
  function loadAeadKeyNonce(key, nonce, isX) {
    if (key.length !== 32)
      abytes(key, 32, "arx key");
    for (let i = 0; i < 8; i++)
      AEAD_K[i] = i32le(key, i * 4);
    if (isX) {
      if (nonce.length !== 24)
        throw new Error("arx: extended nonce must be 24 bytes");
      for (let i = 0; i < 4; i++)
        AEAD_I[i] = i32le(nonce, i * 4);
      chachaCore(SIGMA32, AEAD_K, AEAD_I1, BLK_U32, AEAD_I[0]);
      AEAD_K[0] = BLK_U32[0] - SIGMA32[0] | 0;
      AEAD_K[1] = BLK_U32[1] - SIGMA32[1] | 0;
      AEAD_K[2] = BLK_U32[2] - SIGMA32[2] | 0;
      AEAD_K[3] = BLK_U32[3] - SIGMA32[3] | 0;
      AEAD_K[4] = BLK_U32[12] - AEAD_I[0] | 0;
      AEAD_K[5] = BLK_U32[13] - AEAD_I[1] | 0;
      AEAD_K[6] = BLK_U32[14] - AEAD_I[2] | 0;
      AEAD_K[7] = BLK_U32[15] - AEAD_I[3] | 0;
      AEAD_N[0] = 0;
      AEAD_N[1] = i32le(nonce, 16);
      AEAD_N[2] = i32le(nonce, 20);
    } else {
      if (nonce.length !== 12)
        throw new Error("arx: nonce must be 12 or 16 bytes");
      AEAD_N[0] = i32le(nonce, 0);
      AEAD_N[1] = i32le(nonce, 4);
      AEAD_N[2] = i32le(nonce, 8);
    }
  }
  function xorAeadPayload(src, dst) {
    const len = src.length;
    const fullBytes = len - len % 64;
    let cnt = 1;
    if (fullBytes > 0) {
      if (isLE && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
        const d32 = u32(src);
        const o32 = u32(dst);
        const fullWords = fullBytes / 4;
        for (let p = 0; p < fullWords; p += 16, cnt++) {
          chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
          for (let j = 0; j < 16; j++)
            o32[p + j] = d32[p + j] ^ BLK_U32[j];
        }
      } else {
        for (let pos = 0; pos < fullBytes; pos += 64, cnt++) {
          chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
          if (!isLE)
            swap32IfBE(BLK_U32);
          for (let j = 0; j < 64; j++)
            dst[pos + j] = src[pos + j] ^ BLK_U8[j];
        }
      }
    }
    const rem = len - fullBytes;
    if (rem > 0) {
      chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
      if (!isLE)
        swap32IfBE(BLK_U32);
      for (let j = 0; j < rem; j++)
        dst[fullBytes + j] = src[fullBytes + j] ^ BLK_U8[j];
    }
  }
  function absorbPadded(buf) {
    const len = buf.length;
    let pos = 0;
    if (len >= 128 && isLE) {
      const full32 = len - len % 32;
      if ((buf.byteOffset & 3) === 0) {
        _polyBlocks2Way(POLY_ST, new Int32Array(buf.buffer, buf.byteOffset, full32 / 4), full32 / 4);
        pos = full32;
      } else {
        for (; pos < full32; ) {
          const take = Math.min(4096, full32 - pos);
          CHUNK_U8.set(buf.subarray(pos, pos + take));
          _polyBlocks2Way(POLY_ST, CHUNK_I32, take >>> 2);
          pos += take;
        }
        CHUNK_I32.fill(0);
      }
    }
    const full16 = len - len % 16;
    for (; pos < full16; pos += 16) {
      _polyStep1(POLY_ST, i32le(buf, pos), i32le(buf, pos + 4), i32le(buf, pos + 8), i32le(buf, pos + 12));
    }
    const rem = len - full16;
    if (rem > 0) {
      BLK_U32.fill(0, 0, 4);
      for (let j = 0; j < rem; j++)
        BLK_U8[j] = buf[full16 + j];
      _polyStep1(POLY_ST, i32le(BLK_U8, 0), i32le(BLK_U8, 4), i32le(BLK_U8, 8), i32le(BLK_U8, 12));
    }
  }
  function computeTag(ct, aad, tagOut, off, authKey) {
    const aadLen = aad ? aad.length : 0;
    const wantR2 = isLE && (ct.length >= 128 || aadLen >= 128);
    if (authKey) {
      for (let i = 0; i < 4; i++)
        POLY_PAD[i] = i32le(authKey, 16 + i * 4) >>> 0;
      _polyInitKey(POLY_ST, i32le(authKey, 0), i32le(authKey, 4), i32le(authKey, 8), i32le(authKey, 12), wantR2);
    } else {
      chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, 0);
      POLY_PAD[0] = BLK_U32[4];
      POLY_PAD[1] = BLK_U32[5];
      POLY_PAD[2] = BLK_U32[6];
      POLY_PAD[3] = BLK_U32[7];
      _polyInitKey(POLY_ST, BLK_U32[0] | 0, BLK_U32[1] | 0, BLK_U32[2] | 0, BLK_U32[3] | 0, wantR2);
    }
    if (aadLen > 0)
      absorbPadded(aad);
    if (ct.length > 0)
      absorbPadded(ct);
    _polyStep1(POLY_ST, aadLen | 0, Math.floor(aadLen / 4294967296) | 0, ct.length | 0, Math.floor(ct.length / 4294967296) | 0);
    _polyFinalize(POLY_ST, POLY_PAD, tagOut, off);
  }
  function wipeAead(clearTag) {
    AEAD_K.fill(0);
    AEAD_N.fill(0);
    AEAD_I.fill(0);
    BLK_U32.fill(0);
    POLY_ST.fill(0);
    POLY_PAD.fill(0);
    if (clearTag)
      TAG_BUF.fill(0);
  }
  function pinAAD(AAD) {
    return AAD === void 0 ? void 0 : abytes(AAD, void 0, "AAD").subarray(0, AAD.length);
  }
  function makeAead(isX) {
    return (key, nonce, AAD, ...extra) => {
      _checkExtraAAD(extra, true);
      return {
        encrypt(plaintext, output) {
          const aad = pinAAD(AAD);
          const plength = plaintext.length;
          checkAeadLength(plength);
          const out = _getPoly1305Output(plength + 16, output, key, nonce, aad);
          const oPlain = out.subarray(0, plength);
          try {
            loadAeadKeyNonce(key, nonce, isX);
            let src = plaintext;
            if (output && overlapBytes(plaintext, oPlain) && plaintext.byteOffset < oPlain.byteOffset) {
              oPlain.set(plaintext);
              src = oPlain;
            }
            xorAeadPayload(src, oPlain);
            computeTag(oPlain, aad, out, plength);
            return out;
          } finally {
            wipeAead(false);
          }
        },
        decrypt(ciphertext, output) {
          const aad = pinAAD(AAD);
          const plength = ciphertext.length - 16;
          checkAeadLength(plength);
          const out = _getPoly1305Output(plength, output, key, nonce);
          const data = ciphertext.subarray(0, plength);
          const passedTag = ciphertext.subarray(plength);
          try {
            loadAeadKeyNonce(key, nonce, isX);
            computeTag(data, aad, TAG_BUF, 0);
            if (!equalBytes(passedTag, TAG_BUF))
              throw new Error("invalid tag");
            let src = data;
            if (output && overlapBytes(data, out) && data.byteOffset < out.byteOffset) {
              out.set(data);
              src = out;
            }
            xorAeadPayload(src, out);
            return out;
          } finally {
            wipeAead(true);
          }
        }
      };
    };
  }
  var SIGMA32, AEAD_K, AEAD_N, AEAD_I, AEAD_I1, BLK_U8, BLK_U32, CHUNK_U8, CHUNK_I32, POLY_ST, POLY_PAD, TAG_BUF, MAX_AEAD_LENGTH, xchacha20poly1305;
  var init_chacha = __esm({
    "node_modules/@noble/ciphers/chacha.js"() {
      init_arx();
      init_poly1305();
      init_utils();
      SIGMA32 = /* @__PURE__ */ Uint32Array.of(1634760805, 857760878, 2036477234, 1797285236);
      AEAD_K = /* @__PURE__ */ new Uint32Array(8);
      AEAD_N = /* @__PURE__ */ new Uint32Array(3);
      AEAD_I = /* @__PURE__ */ new Uint32Array(4);
      AEAD_I1 = /* @__PURE__ */ (() => AEAD_I.subarray(1))();
      BLK_U8 = /* @__PURE__ */ new Uint8Array(64);
      BLK_U32 = /* @__PURE__ */ (() => new Uint32Array(BLK_U8.buffer))();
      CHUNK_U8 = /* @__PURE__ */ new Uint8Array(4096);
      CHUNK_I32 = /* @__PURE__ */ (() => new Int32Array(CHUNK_U8.buffer))();
      POLY_ST = /* @__PURE__ */ new Float64Array(18);
      POLY_PAD = /* @__PURE__ */ new Uint32Array(4);
      TAG_BUF = /* @__PURE__ */ new Uint8Array(16);
      MAX_AEAD_LENGTH = 4294967294 * 64;
      xchacha20poly1305 = /* @__PURE__ */ wrapCipher(
        { blockSize: 64, nonceLength: 24, tagLength: 16, withAAD: true },
        /* @__PURE__ */ makeAead(true)
      );
    }
  });

  // node_modules/@noble/hashes/utils.js
  function isBytes2(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  function anumber2(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle2(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle2(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function _checkOutputLength(length, title = "outputLen") {
    anumber2(length, title);
    if (length >= 2 ** 29)
      throw new RangeError(atitle2(title) + "expected fewer than 2^29 bytes");
    return length;
  }
  function abool2(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes2(value, length, title = "") {
    if (isBytes2(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber2(length, "length");
    const bytes = isBytes2(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle2(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function copyBytes2(bytes) {
    return Uint8Array.from(abytes2(bytes));
  }
  function ahash(h) {
    if (typeof h !== "function" || typeof h.create !== "function")
      throw new TypeError("expected hash wrapped by utils.createHasher");
    if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
      throw new TypeError("expected a byte-stream hash");
    anumber2(h.outputLen);
    anumber2(h.blockLen);
    if (h.outputLen < 1 || h.blockLen < 1)
      throw new Error("hash blockLen / outputLen must be >= 1");
  }
  function aexists(instance, checkFinished = true) {
    if (checkFinished !== true && checkFinished !== false)
      throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes2(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function u8(arr) {
    return new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  function u322(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean2(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  function byteSwap2(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap322(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap2(arr[i]);
    }
    return arr;
  }
  function nextTick(onReject) {
    const host = globalThis;
    if (typeof host.scheduler?.yield === "function") {
      const promise = host.scheduler.yield();
      if (onReject)
        promise.catch(onReject);
      return promise;
    }
    return new Promise((resolve) => host.setTimeout(resolve, 0));
  }
  function utf8ToBytes(str) {
    if (typeof str !== "string")
      throw new TypeError("string expected");
    const encoded = new TextEncoder().encode(str);
    try {
      return new Uint8Array(encoded);
    } finally {
      clean2(encoded);
    }
  }
  function kdfInputToBytes(data, errorTitle = "") {
    if (typeof data === "string")
      return utf8ToBytes(data);
    return abytes2(data, void 0, errorTitle);
  }
  function checkOpts2(defaults, opts, title = "opts", keys = []) {
    aopts(defaults, "defaults");
    if (opts !== void 0)
      aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
    if (opts === void 0)
      return merged;
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
      return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
      if (hasOwn(opts, k)) {
        if (!Object.prototype.propertyIsEnumerable.call(opts, k))
          merged[k] = opts[k];
      } else if (k in opts) {
        for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
          if (!hasOwn(p, k))
            continue;
          if (p === Object.prototype)
            break;
          throw new TypeError(`"${k}" option must be an own property`);
        }
      }
    }
    return merged;
  }
  function _hashOnce(hash, message) {
    try {
      _checkOutputLength(hash.outputLen);
      return hash.update(message).digest();
    } catch (error) {
      hash.destroy();
      throw error;
    }
  }
  function _digestOutput(hash) {
    let out;
    try {
      out = new Uint8Array(_checkOutputLength(hash.outputLen));
      hash.digestInto(out);
      return out;
    } catch (error) {
      if (out)
        clean2(out);
      hash.destroy();
      throw error;
    }
  }
  function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) => (
      // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
      // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
      // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
      onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
    );
    return Object.freeze(Object.assign(oneShot, stateful));
  }
  function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
      Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
      const h = hashCons(opts);
      try {
        return h.update(msg).digest();
      } catch (error) {
        h.destroy();
        throw error;
      }
    };
    return _initHasher(hashC, hashCons, info);
  }
  function randomBytes2(bytesLength = 32) {
    anumber2(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var atitle2, hasOwn, aobject, aopts, isLE2, swap8IfBE, swap32IfBE2, oidNist;
  var init_utils2 = __esm({
    "node_modules/@noble/hashes/utils.js"() {
      atitle2 = (title) => title ? `"${title}" ` : "";
      hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
      aobject = (value, label) => {
        if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
          throw new TypeError(atitle2(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
      };
      aopts = (value, label) => {
        aobject(value, label);
        if (ArrayBuffer.isView(value))
          throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
        if (hasOwn(value, "__proto__"))
          throw new TypeError(`"${label}.__proto__" is not allowed`);
      };
      isLE2 = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
      swap8IfBE = isLE2 ? (n) => n : (n) => byteSwap2(n) >>> 0;
      swap32IfBE2 = isLE2 ? (u) => u : byteSwap322;
      oidNist = (suffix) => ({
        // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
        // Larger suffix values would need base-128 OID encoding and a different length byte.
        oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
      });
    }
  });

  // node_modules/@noble/hashes/_blake.js
  var BSIGMA;
  var init_blake = __esm({
    "node_modules/@noble/hashes/_blake.js"() {
      BSIGMA = /* @__PURE__ */ (() => {
        const hex = "0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0";
        const t = new Uint8Array(256);
        for (let i = 0; i < 256; i++)
          t[i] = parseInt(hex[i % 160], 16);
        return t;
      })();
    }
  });

  // node_modules/@noble/hashes/_u64.js
  function setU64FromNum(view, byteOffset, n, isLE3) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE3 ? l : h, isLE3);
    view.setUint32(byteOffset + 4, isLE3 ? h : l, isLE3);
  }
  var fromNumH, fromNumL;
  var init_u64 = __esm({
    "node_modules/@noble/hashes/_u64.js"() {
      fromNumH = (n) => n / 2 ** 32 | 0;
      fromNumL = (n) => n >>> 0;
    }
  });

  // node_modules/@noble/hashes/_md.js
  function _primeRoots(out, fn, check) {
    let h = 0;
    for (let p = 2, i = 0; i < out.length; p++) {
      let d = 2;
      while (p % d)
        d++;
      if (d === p) {
        const w = fn(p) % 1 * 2 ** 32 | 0;
        out[i++] = w;
        h = (h << 5) - h + w | 0;
      }
    }
    if (h !== check)
      throw new Error("invalid SHA2 constants");
    return out;
  }
  var HashMD, SHA256_IV;
  var init_md = __esm({
    "node_modules/@noble/hashes/_md.js"() {
      init_u64();
      init_utils2();
      HashMD = class {
        blockLen;
        outputLen;
        canXOF = false;
        padOffset;
        isLE;
        // For partial updates less than block size
        buffer;
        view;
        finished = false;
        length = 0;
        pos = 0;
        destroyed = false;
        constructor(blockLen, outputLen, padOffset, isLE3) {
          anumber2(blockLen, "blockLen");
          anumber2(outputLen, "outputLen");
          anumber2(padOffset, "padOffset");
          abool2(isLE3, "isLE");
          this.blockLen = blockLen;
          this.outputLen = outputLen;
          this.padOffset = padOffset;
          this.isLE = isLE3;
          this.buffer = new Uint8Array(blockLen);
          this.view = createView(this.buffer);
        }
        update(data) {
          aexists(this);
          abytes2(data);
          const { view, buffer, blockLen } = this;
          const len = data.length;
          let processed = false;
          for (let pos = 0; pos < len; ) {
            const take = Math.min(blockLen - this.pos, len - pos);
            if (take === blockLen) {
              if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
                buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
                this.process(view, 0);
                buffer.fill(0);
                pos += blockLen;
                processed = true;
                continue;
              }
              const dataView = createView(data);
              for (; blockLen <= len - pos; pos += blockLen)
                this.process(dataView, pos);
              processed = true;
              continue;
            }
            buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
            this.pos += take;
            pos += take;
            if (this.pos === blockLen) {
              this.process(view, 0);
              this.pos = 0;
              processed = true;
            }
          }
          this.length += data.length;
          if (processed)
            this.roundClean();
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          this.finished = true;
          const { buffer, view, blockLen, isLE: isLE3 } = this;
          let { pos } = this;
          buffer[pos++] = 128;
          buffer.fill(0, pos);
          if (this.padOffset > blockLen - pos) {
            this.process(view, 0);
            buffer.fill(0);
          }
          setU64FromNum(view, blockLen - 8, this.length * 8, isLE3);
          this.process(view, 0);
          this.roundClean();
          const len = this.outputLen;
          const outLen = len / 4;
          const state = this.get();
          if (len % 4 || outLen > state.length)
            throw new Error("invalid outputLen");
          for (let i = 0, p = 0; i < outLen; i++, p += 4) {
            const w = state[i];
            if (isLE3) {
              out[p] = w;
              out[p + 1] = w >>> 8;
              out[p + 2] = w >>> 16;
              out[p + 3] = w >>> 24;
            } else {
              out[p] = w >>> 24;
              out[p + 1] = w >>> 16;
              out[p + 2] = w >>> 8;
              out[p + 3] = w;
            }
          }
        }
        digest() {
          const { buffer, outputLen } = this;
          this.digestInto(buffer);
          const res = buffer.slice(0, outputLen);
          this.destroy();
          return res;
        }
        _cloneIntoMeta(to) {
          const { buffer, length, finished, destroyed, pos } = this;
          to.destroyed = destroyed;
          to.finished = finished;
          to.length = length;
          to.pos = pos;
          if (pos)
            to.buffer.set(buffer);
          return to;
        }
        clone() {
          return this._cloneInto();
        }
      };
      SHA256_IV = /* @__PURE__ */ _primeRoots(
        /* @__PURE__ */ new Uint32Array(8),
        Math.sqrt,
        -1516613119
      );
    }
  });

  // node_modules/@noble/hashes/blake2.js
  function checkBlake2Opts(outputLen, opts = {}, keyLen, saltLen, persLen) {
    anumber2(keyLen);
    if (outputLen <= 0 || outputLen > keyLen)
      throw new Error('"dkLen" must be 1..' + keyLen + ", got " + outputLen);
    const { key, salt, personalization } = opts;
    if (key !== void 0 && (key.length < 1 || key.length > keyLen))
      throw new Error('"key" expected to be undefined or of length=1..' + keyLen);
    if (salt !== void 0)
      abytes2(salt, saltLen, "salt");
    if (personalization !== void 0)
      abytes2(personalization, persLen, "personalization");
  }
  var B2_KEYS, B2B_IV, BSIGMA2, swapWordsIfBE, _BLAKE2, _BLAKE2b, blake2b;
  var init_blake2 = __esm({
    "node_modules/@noble/hashes/blake2.js"() {
      init_blake();
      init_utils2();
      B2_KEYS = ["dkLen", "key", "salt", "personalization"];
      B2B_IV = /* @__PURE__ */ Int32Array.from([
        4089235720,
        1779033703,
        2227873595,
        3144134277,
        4271175723,
        1013904242,
        1595750129,
        2773480762,
        2917565137,
        1359893119,
        725511199,
        2600822924,
        4215389547,
        528734635,
        327033209,
        1541459225
      ]);
      BSIGMA2 = /* @__PURE__ */ (() => {
        const t = new Uint8Array(192);
        for (let i = 0; i < 192; i++)
          t[i] = BSIGMA[i] << 1;
        return t;
      })();
      swapWordsIfBE = swap32IfBE2;
      _BLAKE2 = class {
        S;
        buffer;
        buffer32;
        words;
        finished = false;
        destroyed = false;
        length = 0;
        pos = 0;
        blockLen;
        outputLen;
        canXOF = false;
        constructor(blockLen, outputLen, words) {
          anumber2(blockLen);
          anumber2(outputLen);
          this.blockLen = blockLen;
          this.outputLen = outputLen;
          this.buffer = new Uint8Array(blockLen);
          this.words = words || Uint32Array;
          this.buffer32 = new this.words(this.buffer.buffer, 0, blockLen >>> 2);
        }
        update(data) {
          aexists(this);
          abytes2(data);
          const { blockLen, buffer, buffer32 } = this;
          const len = data.length;
          const offset = data.byteOffset;
          const buf = data.buffer;
          for (let pos = 0; pos < len; ) {
            if (this.pos === blockLen) {
              swapWordsIfBE(buffer32);
              this.compress(buffer32, 0, false);
              swapWordsIfBE(buffer32);
              this.pos = 0;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            const dataOffset = offset + pos;
            if (take === blockLen && !(dataOffset % 4) && pos + take < len) {
              const data32 = new this.words(buf, dataOffset, Math.floor((len - pos) / 4));
              swapWordsIfBE(data32);
              for (let pos32 = 0; pos + blockLen < len; pos32 += buffer32.length, pos += blockLen) {
                this.length += blockLen;
                this.compress(data32, pos32, false);
              }
              swapWordsIfBE(data32);
              continue;
            }
            buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
            this.pos += take;
            this.length += take;
            pos += take;
          }
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          if (out.byteOffset & 3)
            throw new RangeError('"output" expected 4-byte aligned byteOffset, got ' + out.byteOffset);
          const { pos, buffer32 } = this;
          this.finished = true;
          this.buffer.fill(0, pos);
          swapWordsIfBE(buffer32);
          this.compress(buffer32, 0, true);
          swapWordsIfBE(buffer32);
          const state = this.get();
          const out32 = out === this.buffer ? buffer32 : u322(out);
          const full = Math.floor(this.outputLen / 4);
          for (let i = 0; i < full; i++)
            out32[i] = swap8IfBE(state[i]);
          const tail = this.outputLen % 4;
          if (!tail)
            return;
          const off = full * 4;
          const word = state[full];
          for (let i = 0; i < tail; i++)
            out[off + i] = word >>> 8 * i;
        }
        digest() {
          const { buffer, outputLen } = this;
          this.digestInto(buffer);
          const res = buffer.slice(0, outputLen);
          this.destroy();
          return res;
        }
        _cloneInto(to) {
          const { buffer, length, finished, destroyed, outputLen, pos } = this;
          to ||= new this.constructor({ dkLen: outputLen });
          if (this.S)
            to.S.set(this.S);
          to.buffer.set(buffer);
          to.destroyed = destroyed;
          to.finished = finished;
          to.length = length;
          to.pos = pos;
          to.outputLen = outputLen;
          return to;
        }
        clone() {
          return this._cloneInto();
        }
      };
      _BLAKE2b = class extends _BLAKE2 {
        // Same IV words as SHA-512 / BLAKE2b, encoded as LE u32 low/high halves.
        S = B2B_IV.slice();
        constructor(opts = {}) {
          opts = checkOpts2({}, opts, "opts", B2_KEYS);
          const olen = opts.dkLen === void 0 ? 64 : opts.dkLen;
          super(128, olen, Int32Array);
          checkBlake2Opts(olen, opts, 64, 16, 16);
          let { key, personalization, salt } = opts;
          let keyLength = 0;
          if (key !== void 0) {
            abytes2(key, void 0, "key");
            keyLength = key.length;
          }
          const H = this.S;
          H[0] ^= this.outputLen | keyLength << 8 | 1 << 16 | 1 << 24;
          if (salt !== void 0) {
            const slt = u322(copyBytes2(salt));
            for (let i = 0; i < 4; i++)
              H[8 + i] ^= swap8IfBE(slt[i]);
          }
          if (personalization !== void 0) {
            const pers = u322(copyBytes2(personalization));
            for (let i = 0; i < 4; i++)
              H[12 + i] ^= swap8IfBE(pers[i]);
          }
          if (key !== void 0) {
            const tmp = new Uint8Array(this.blockLen);
            tmp.set(key);
            this.update(tmp);
            clean2(tmp);
          }
        }
        get() {
          return this.S;
        }
        // BEGIN generated BLAKE2b compression
        // Generated by test/misc/unrolled-blake2.js from RFC 7693 SIGMA. Do not edit by hand.
        // Work vector in 32 scalar locals, one round body looped twelve times with pure int32
        // unsigned-compare carries and pre-doubled BSIGMA2 (avoids float64 carries and divisions).
        // prettier-ignore
        compress(msg, offset, isLast) {
          const length = this.length, H = this.S;
          let v0l = H[0], v0h = H[1];
          let v1l = H[2], v1h = H[3];
          let v2l = H[4], v2h = H[5];
          let v3l = H[6], v3h = H[7];
          let v4l = H[8], v4h = H[9];
          let v5l = H[10], v5h = H[11];
          let v6l = H[12], v6h = H[13];
          let v7l = H[14], v7h = H[15];
          let v8l = B2B_IV[0], v8h = B2B_IV[1];
          let v9l = B2B_IV[2], v9h = B2B_IV[3];
          let v10l = B2B_IV[4], v10h = B2B_IV[5];
          let v11l = B2B_IV[6], v11h = B2B_IV[7];
          let v12l = B2B_IV[8] ^ (length | 0), v12h = B2B_IV[9] ^ (length / 4294967296 | 0);
          let v13l = B2B_IV[10], v13h = B2B_IV[11];
          let v14l = isLast ? ~B2B_IV[12] : B2B_IV[12], v14h = isLast ? ~B2B_IV[13] : B2B_IV[13];
          let v15l = B2B_IV[14], v15h = B2B_IV[15];
          let xh = 0, xl = 0, m = 0;
          const S = BSIGMA2;
          for (let j = 0; j < 192; j += 16) {
            m = S[j];
            xl = v0l + v4l | 0;
            xh = +(xl >>> 0 < v0l >>> 0);
            v0l = xl + msg[offset + m] | 0;
            xh = xh + +(v0l >>> 0 < xl >>> 0) | 0;
            v0h = ((v0h + v4h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v12h ^ v0h;
            xl = v12l ^ v0l;
            v12h = xl;
            v12l = xh;
            xl = v8l + v12l | 0;
            v8h = (v8h + v12h | 0) + +(xl >>> 0 < v8l >>> 0) | 0;
            v8l = xl;
            xh = v4h ^ v8h;
            xl = v4l ^ v8l;
            v4h = xh >>> 24 | xl << 8;
            v4l = xh << 8 | xl >>> 24;
            m = S[j + 1];
            xl = v0l + v4l | 0;
            xh = +(xl >>> 0 < v0l >>> 0);
            v0l = xl + msg[offset + m] | 0;
            xh = xh + +(v0l >>> 0 < xl >>> 0) | 0;
            v0h = ((v0h + v4h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v12h ^ v0h;
            xl = v12l ^ v0l;
            v12h = xh >>> 16 | xl << 16;
            v12l = xh << 16 | xl >>> 16;
            xl = v8l + v12l | 0;
            v8h = (v8h + v12h | 0) + +(xl >>> 0 < v8l >>> 0) | 0;
            v8l = xl;
            xh = v4h ^ v8h;
            xl = v4l ^ v8l;
            v4h = xh << 1 | xl >>> 31;
            v4l = xh >>> 31 | xl << 1;
            m = S[j + 2];
            xl = v1l + v5l | 0;
            xh = +(xl >>> 0 < v1l >>> 0);
            v1l = xl + msg[offset + m] | 0;
            xh = xh + +(v1l >>> 0 < xl >>> 0) | 0;
            v1h = ((v1h + v5h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v13h ^ v1h;
            xl = v13l ^ v1l;
            v13h = xl;
            v13l = xh;
            xl = v9l + v13l | 0;
            v9h = (v9h + v13h | 0) + +(xl >>> 0 < v9l >>> 0) | 0;
            v9l = xl;
            xh = v5h ^ v9h;
            xl = v5l ^ v9l;
            v5h = xh >>> 24 | xl << 8;
            v5l = xh << 8 | xl >>> 24;
            m = S[j + 3];
            xl = v1l + v5l | 0;
            xh = +(xl >>> 0 < v1l >>> 0);
            v1l = xl + msg[offset + m] | 0;
            xh = xh + +(v1l >>> 0 < xl >>> 0) | 0;
            v1h = ((v1h + v5h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v13h ^ v1h;
            xl = v13l ^ v1l;
            v13h = xh >>> 16 | xl << 16;
            v13l = xh << 16 | xl >>> 16;
            xl = v9l + v13l | 0;
            v9h = (v9h + v13h | 0) + +(xl >>> 0 < v9l >>> 0) | 0;
            v9l = xl;
            xh = v5h ^ v9h;
            xl = v5l ^ v9l;
            v5h = xh << 1 | xl >>> 31;
            v5l = xh >>> 31 | xl << 1;
            m = S[j + 4];
            xl = v2l + v6l | 0;
            xh = +(xl >>> 0 < v2l >>> 0);
            v2l = xl + msg[offset + m] | 0;
            xh = xh + +(v2l >>> 0 < xl >>> 0) | 0;
            v2h = ((v2h + v6h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v14h ^ v2h;
            xl = v14l ^ v2l;
            v14h = xl;
            v14l = xh;
            xl = v10l + v14l | 0;
            v10h = (v10h + v14h | 0) + +(xl >>> 0 < v10l >>> 0) | 0;
            v10l = xl;
            xh = v6h ^ v10h;
            xl = v6l ^ v10l;
            v6h = xh >>> 24 | xl << 8;
            v6l = xh << 8 | xl >>> 24;
            m = S[j + 5];
            xl = v2l + v6l | 0;
            xh = +(xl >>> 0 < v2l >>> 0);
            v2l = xl + msg[offset + m] | 0;
            xh = xh + +(v2l >>> 0 < xl >>> 0) | 0;
            v2h = ((v2h + v6h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v14h ^ v2h;
            xl = v14l ^ v2l;
            v14h = xh >>> 16 | xl << 16;
            v14l = xh << 16 | xl >>> 16;
            xl = v10l + v14l | 0;
            v10h = (v10h + v14h | 0) + +(xl >>> 0 < v10l >>> 0) | 0;
            v10l = xl;
            xh = v6h ^ v10h;
            xl = v6l ^ v10l;
            v6h = xh << 1 | xl >>> 31;
            v6l = xh >>> 31 | xl << 1;
            m = S[j + 6];
            xl = v3l + v7l | 0;
            xh = +(xl >>> 0 < v3l >>> 0);
            v3l = xl + msg[offset + m] | 0;
            xh = xh + +(v3l >>> 0 < xl >>> 0) | 0;
            v3h = ((v3h + v7h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v15h ^ v3h;
            xl = v15l ^ v3l;
            v15h = xl;
            v15l = xh;
            xl = v11l + v15l | 0;
            v11h = (v11h + v15h | 0) + +(xl >>> 0 < v11l >>> 0) | 0;
            v11l = xl;
            xh = v7h ^ v11h;
            xl = v7l ^ v11l;
            v7h = xh >>> 24 | xl << 8;
            v7l = xh << 8 | xl >>> 24;
            m = S[j + 7];
            xl = v3l + v7l | 0;
            xh = +(xl >>> 0 < v3l >>> 0);
            v3l = xl + msg[offset + m] | 0;
            xh = xh + +(v3l >>> 0 < xl >>> 0) | 0;
            v3h = ((v3h + v7h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v15h ^ v3h;
            xl = v15l ^ v3l;
            v15h = xh >>> 16 | xl << 16;
            v15l = xh << 16 | xl >>> 16;
            xl = v11l + v15l | 0;
            v11h = (v11h + v15h | 0) + +(xl >>> 0 < v11l >>> 0) | 0;
            v11l = xl;
            xh = v7h ^ v11h;
            xl = v7l ^ v11l;
            v7h = xh << 1 | xl >>> 31;
            v7l = xh >>> 31 | xl << 1;
            m = S[j + 8];
            xl = v0l + v5l | 0;
            xh = +(xl >>> 0 < v0l >>> 0);
            v0l = xl + msg[offset + m] | 0;
            xh = xh + +(v0l >>> 0 < xl >>> 0) | 0;
            v0h = ((v0h + v5h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v15h ^ v0h;
            xl = v15l ^ v0l;
            v15h = xl;
            v15l = xh;
            xl = v10l + v15l | 0;
            v10h = (v10h + v15h | 0) + +(xl >>> 0 < v10l >>> 0) | 0;
            v10l = xl;
            xh = v5h ^ v10h;
            xl = v5l ^ v10l;
            v5h = xh >>> 24 | xl << 8;
            v5l = xh << 8 | xl >>> 24;
            m = S[j + 9];
            xl = v0l + v5l | 0;
            xh = +(xl >>> 0 < v0l >>> 0);
            v0l = xl + msg[offset + m] | 0;
            xh = xh + +(v0l >>> 0 < xl >>> 0) | 0;
            v0h = ((v0h + v5h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v15h ^ v0h;
            xl = v15l ^ v0l;
            v15h = xh >>> 16 | xl << 16;
            v15l = xh << 16 | xl >>> 16;
            xl = v10l + v15l | 0;
            v10h = (v10h + v15h | 0) + +(xl >>> 0 < v10l >>> 0) | 0;
            v10l = xl;
            xh = v5h ^ v10h;
            xl = v5l ^ v10l;
            v5h = xh << 1 | xl >>> 31;
            v5l = xh >>> 31 | xl << 1;
            m = S[j + 10];
            xl = v1l + v6l | 0;
            xh = +(xl >>> 0 < v1l >>> 0);
            v1l = xl + msg[offset + m] | 0;
            xh = xh + +(v1l >>> 0 < xl >>> 0) | 0;
            v1h = ((v1h + v6h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v12h ^ v1h;
            xl = v12l ^ v1l;
            v12h = xl;
            v12l = xh;
            xl = v11l + v12l | 0;
            v11h = (v11h + v12h | 0) + +(xl >>> 0 < v11l >>> 0) | 0;
            v11l = xl;
            xh = v6h ^ v11h;
            xl = v6l ^ v11l;
            v6h = xh >>> 24 | xl << 8;
            v6l = xh << 8 | xl >>> 24;
            m = S[j + 11];
            xl = v1l + v6l | 0;
            xh = +(xl >>> 0 < v1l >>> 0);
            v1l = xl + msg[offset + m] | 0;
            xh = xh + +(v1l >>> 0 < xl >>> 0) | 0;
            v1h = ((v1h + v6h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v12h ^ v1h;
            xl = v12l ^ v1l;
            v12h = xh >>> 16 | xl << 16;
            v12l = xh << 16 | xl >>> 16;
            xl = v11l + v12l | 0;
            v11h = (v11h + v12h | 0) + +(xl >>> 0 < v11l >>> 0) | 0;
            v11l = xl;
            xh = v6h ^ v11h;
            xl = v6l ^ v11l;
            v6h = xh << 1 | xl >>> 31;
            v6l = xh >>> 31 | xl << 1;
            m = S[j + 12];
            xl = v2l + v7l | 0;
            xh = +(xl >>> 0 < v2l >>> 0);
            v2l = xl + msg[offset + m] | 0;
            xh = xh + +(v2l >>> 0 < xl >>> 0) | 0;
            v2h = ((v2h + v7h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v13h ^ v2h;
            xl = v13l ^ v2l;
            v13h = xl;
            v13l = xh;
            xl = v8l + v13l | 0;
            v8h = (v8h + v13h | 0) + +(xl >>> 0 < v8l >>> 0) | 0;
            v8l = xl;
            xh = v7h ^ v8h;
            xl = v7l ^ v8l;
            v7h = xh >>> 24 | xl << 8;
            v7l = xh << 8 | xl >>> 24;
            m = S[j + 13];
            xl = v2l + v7l | 0;
            xh = +(xl >>> 0 < v2l >>> 0);
            v2l = xl + msg[offset + m] | 0;
            xh = xh + +(v2l >>> 0 < xl >>> 0) | 0;
            v2h = ((v2h + v7h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v13h ^ v2h;
            xl = v13l ^ v2l;
            v13h = xh >>> 16 | xl << 16;
            v13l = xh << 16 | xl >>> 16;
            xl = v8l + v13l | 0;
            v8h = (v8h + v13h | 0) + +(xl >>> 0 < v8l >>> 0) | 0;
            v8l = xl;
            xh = v7h ^ v8h;
            xl = v7l ^ v8l;
            v7h = xh << 1 | xl >>> 31;
            v7l = xh >>> 31 | xl << 1;
            m = S[j + 14];
            xl = v3l + v4l | 0;
            xh = +(xl >>> 0 < v3l >>> 0);
            v3l = xl + msg[offset + m] | 0;
            xh = xh + +(v3l >>> 0 < xl >>> 0) | 0;
            v3h = ((v3h + v4h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v14h ^ v3h;
            xl = v14l ^ v3l;
            v14h = xl;
            v14l = xh;
            xl = v9l + v14l | 0;
            v9h = (v9h + v14h | 0) + +(xl >>> 0 < v9l >>> 0) | 0;
            v9l = xl;
            xh = v4h ^ v9h;
            xl = v4l ^ v9l;
            v4h = xh >>> 24 | xl << 8;
            v4l = xh << 8 | xl >>> 24;
            m = S[j + 15];
            xl = v3l + v4l | 0;
            xh = +(xl >>> 0 < v3l >>> 0);
            v3l = xl + msg[offset + m] | 0;
            xh = xh + +(v3l >>> 0 < xl >>> 0) | 0;
            v3h = ((v3h + v4h | 0) + msg[offset + m + 1] | 0) + xh | 0;
            xh = v14h ^ v3h;
            xl = v14l ^ v3l;
            v14h = xh >>> 16 | xl << 16;
            v14l = xh << 16 | xl >>> 16;
            xl = v9l + v14l | 0;
            v9h = (v9h + v14h | 0) + +(xl >>> 0 < v9l >>> 0) | 0;
            v9l = xl;
            xh = v4h ^ v9h;
            xl = v4l ^ v9l;
            v4h = xh << 1 | xl >>> 31;
            v4l = xh >>> 31 | xl << 1;
          }
          H[0] ^= v0l ^ v8l;
          H[1] ^= v0h ^ v8h;
          H[2] ^= v1l ^ v9l;
          H[3] ^= v1h ^ v9h;
          H[4] ^= v2l ^ v10l;
          H[5] ^= v2h ^ v10h;
          H[6] ^= v3l ^ v11l;
          H[7] ^= v3h ^ v11h;
          H[8] ^= v4l ^ v12l;
          H[9] ^= v4h ^ v12h;
          H[10] ^= v5l ^ v13l;
          H[11] ^= v5h ^ v13h;
          H[12] ^= v6l ^ v14l;
          H[13] ^= v6h ^ v14h;
          H[14] ^= v7l ^ v15l;
          H[15] ^= v7h ^ v15h;
        }
        // END generated BLAKE2b compression
        destroy() {
          this.destroyed = true;
          clean2(this.buffer32, this.S);
        }
      };
      blake2b = /* @__PURE__ */ _createHasher((opts) => new _BLAKE2b(opts));
    }
  });

  // node_modules/@noble/hashes/argon2.js
  function P(s, d) {
    s &= 511;
    d &= 1023;
    let rl = 0, xl = 0, xh = 0;
    let V00l = A2_BUF[s], V00h = A2_BUF[s + 1];
    let V01l = A2_BUF[s + 2], V01h = A2_BUF[s + 3];
    let V02l = A2_BUF[s + 4], V02h = A2_BUF[s + 5];
    let V03l = A2_BUF[s + 6], V03h = A2_BUF[s + 7];
    let V04l = A2_BUF[s + 8], V04h = A2_BUF[s + 9];
    let V05l = A2_BUF[s + 10], V05h = A2_BUF[s + 11];
    let V06l = A2_BUF[s + 12], V06h = A2_BUF[s + 13];
    let V07l = A2_BUF[s + 14], V07h = A2_BUF[s + 15];
    let V08l = A2_BUF[s + 16], V08h = A2_BUF[s + 17];
    let V09l = A2_BUF[s + 18], V09h = A2_BUF[s + 19];
    let V10l = A2_BUF[s + 20], V10h = A2_BUF[s + 21];
    let V11l = A2_BUF[s + 22], V11h = A2_BUF[s + 23];
    let V12l = A2_BUF[s + 24], V12h = A2_BUF[s + 25];
    let V13l = A2_BUF[s + 26], V13h = A2_BUF[s + 27];
    let V14l = A2_BUF[s + 28], V14h = A2_BUF[s + 29];
    let V15l = A2_BUF[s + 30], V15h = A2_BUF[s + 31];
    for (let r = 0; ; r++) {
      rl = (V00l + V04l | 0) + (Math.imul(V00l, V04l) << 1) | 0;
      V00h = (V00h + V04h | 0) + fHi(V00l, V04l, rl) | 0;
      V00l = rl;
      xh = V12h ^ V00h;
      V12h = V12l ^ V00l;
      V12l = xh;
      rl = (V01l + V05l | 0) + (Math.imul(V01l, V05l) << 1) | 0;
      V01h = (V01h + V05h | 0) + fHi(V01l, V05l, rl) | 0;
      V01l = rl;
      xh = V13h ^ V01h;
      V13h = V13l ^ V01l;
      V13l = xh;
      rl = (V02l + V06l | 0) + (Math.imul(V02l, V06l) << 1) | 0;
      V02h = (V02h + V06h | 0) + fHi(V02l, V06l, rl) | 0;
      V02l = rl;
      xh = V14h ^ V02h;
      V14h = V14l ^ V02l;
      V14l = xh;
      rl = (V03l + V07l | 0) + (Math.imul(V03l, V07l) << 1) | 0;
      V03h = (V03h + V07h | 0) + fHi(V03l, V07l, rl) | 0;
      V03l = rl;
      xh = V15h ^ V03h;
      V15h = V15l ^ V03l;
      V15l = xh;
      rl = (V08l + V12l | 0) + (Math.imul(V08l, V12l) << 1) | 0;
      V08h = (V08h + V12h | 0) + fHi(V08l, V12l, rl) | 0;
      V08l = rl;
      xh = V04h ^ V08h;
      xl = V04l ^ V08l;
      V04h = xh >>> 24 | xl << 8;
      V04l = xh << 8 | xl >>> 24;
      rl = (V09l + V13l | 0) + (Math.imul(V09l, V13l) << 1) | 0;
      V09h = (V09h + V13h | 0) + fHi(V09l, V13l, rl) | 0;
      V09l = rl;
      xh = V05h ^ V09h;
      xl = V05l ^ V09l;
      V05h = xh >>> 24 | xl << 8;
      V05l = xh << 8 | xl >>> 24;
      rl = (V10l + V14l | 0) + (Math.imul(V10l, V14l) << 1) | 0;
      V10h = (V10h + V14h | 0) + fHi(V10l, V14l, rl) | 0;
      V10l = rl;
      xh = V06h ^ V10h;
      xl = V06l ^ V10l;
      V06h = xh >>> 24 | xl << 8;
      V06l = xh << 8 | xl >>> 24;
      rl = (V11l + V15l | 0) + (Math.imul(V11l, V15l) << 1) | 0;
      V11h = (V11h + V15h | 0) + fHi(V11l, V15l, rl) | 0;
      V11l = rl;
      xh = V07h ^ V11h;
      xl = V07l ^ V11l;
      V07h = xh >>> 24 | xl << 8;
      V07l = xh << 8 | xl >>> 24;
      rl = (V00l + V04l | 0) + (Math.imul(V00l, V04l) << 1) | 0;
      V00h = (V00h + V04h | 0) + fHi(V00l, V04l, rl) | 0;
      V00l = rl;
      xh = V12h ^ V00h;
      xl = V12l ^ V00l;
      V12h = xh >>> 16 | xl << 16;
      V12l = xh << 16 | xl >>> 16;
      rl = (V01l + V05l | 0) + (Math.imul(V01l, V05l) << 1) | 0;
      V01h = (V01h + V05h | 0) + fHi(V01l, V05l, rl) | 0;
      V01l = rl;
      xh = V13h ^ V01h;
      xl = V13l ^ V01l;
      V13h = xh >>> 16 | xl << 16;
      V13l = xh << 16 | xl >>> 16;
      rl = (V02l + V06l | 0) + (Math.imul(V02l, V06l) << 1) | 0;
      V02h = (V02h + V06h | 0) + fHi(V02l, V06l, rl) | 0;
      V02l = rl;
      xh = V14h ^ V02h;
      xl = V14l ^ V02l;
      V14h = xh >>> 16 | xl << 16;
      V14l = xh << 16 | xl >>> 16;
      rl = (V03l + V07l | 0) + (Math.imul(V03l, V07l) << 1) | 0;
      V03h = (V03h + V07h | 0) + fHi(V03l, V07l, rl) | 0;
      V03l = rl;
      xh = V15h ^ V03h;
      xl = V15l ^ V03l;
      V15h = xh >>> 16 | xl << 16;
      V15l = xh << 16 | xl >>> 16;
      rl = (V08l + V12l | 0) + (Math.imul(V08l, V12l) << 1) | 0;
      V08h = (V08h + V12h | 0) + fHi(V08l, V12l, rl) | 0;
      V08l = rl;
      xh = V04h ^ V08h;
      xl = V04l ^ V08l;
      V04h = xh << 1 | xl >>> 31;
      V04l = xh >>> 31 | xl << 1;
      rl = (V09l + V13l | 0) + (Math.imul(V09l, V13l) << 1) | 0;
      V09h = (V09h + V13h | 0) + fHi(V09l, V13l, rl) | 0;
      V09l = rl;
      xh = V05h ^ V09h;
      xl = V05l ^ V09l;
      V05h = xh << 1 | xl >>> 31;
      V05l = xh >>> 31 | xl << 1;
      rl = (V10l + V14l | 0) + (Math.imul(V10l, V14l) << 1) | 0;
      V10h = (V10h + V14h | 0) + fHi(V10l, V14l, rl) | 0;
      V10l = rl;
      xh = V06h ^ V10h;
      xl = V06l ^ V10l;
      V06h = xh << 1 | xl >>> 31;
      V06l = xh >>> 31 | xl << 1;
      rl = (V11l + V15l | 0) + (Math.imul(V11l, V15l) << 1) | 0;
      V11h = (V11h + V15h | 0) + fHi(V11l, V15l, rl) | 0;
      V11l = rl;
      xh = V07h ^ V11h;
      xl = V07l ^ V11l;
      V07h = xh << 1 | xl >>> 31;
      V07l = xh >>> 31 | xl << 1;
      if (r)
        break;
      xl = V04l;
      V04l = V05l;
      V05l = V06l;
      V06l = V07l;
      V07l = xl;
      xh = V04h;
      V04h = V05h;
      V05h = V06h;
      V06h = V07h;
      V07h = xh;
      xl = V08l;
      V08l = V10l;
      V10l = xl;
      xl = V09l;
      V09l = V11l;
      V11l = xl;
      xh = V08h;
      V08h = V10h;
      V10h = xh;
      xh = V09h;
      V09h = V11h;
      V11h = xh;
      xl = V15l;
      V15l = V14l;
      V14l = V13l;
      V13l = V12l;
      V12l = xl;
      xh = V15h;
      V15h = V14h;
      V14h = V13h;
      V13h = V12h;
      V12h = xh;
    }
    A2_BUF[d] = V00l;
    A2_BUF[d + 1] = V00h;
    A2_BUF[d + 2] = V01l;
    A2_BUF[d + 3] = V01h;
    A2_BUF[d + 32] = V02l;
    A2_BUF[d + 33] = V02h;
    A2_BUF[d + 34] = V03l;
    A2_BUF[d + 35] = V03h;
    A2_BUF[d + 64] = V07l;
    A2_BUF[d + 65] = V07h;
    A2_BUF[d + 66] = V04l;
    A2_BUF[d + 67] = V04h;
    A2_BUF[d + 96] = V05l;
    A2_BUF[d + 97] = V05h;
    A2_BUF[d + 98] = V06l;
    A2_BUF[d + 99] = V06h;
    A2_BUF[d + 128] = V10l;
    A2_BUF[d + 129] = V10h;
    A2_BUF[d + 130] = V11l;
    A2_BUF[d + 131] = V11h;
    A2_BUF[d + 160] = V08l;
    A2_BUF[d + 161] = V08h;
    A2_BUF[d + 162] = V09l;
    A2_BUF[d + 163] = V09h;
    A2_BUF[d + 192] = V13l;
    A2_BUF[d + 193] = V13h;
    A2_BUF[d + 194] = V14l;
    A2_BUF[d + 195] = V14h;
    A2_BUF[d + 224] = V15l;
    A2_BUF[d + 225] = V15h;
    A2_BUF[d + 226] = V12l;
    A2_BUF[d + 227] = V12h;
  }
  function block(x, xPos, yPos, outPos, xorOut) {
    xPos &= 1073741823;
    yPos &= 1073741823;
    outPos &= 1073741823;
    for (let i = 0; i < 256; i += 4) {
      A2_BUF[i] = x[xPos + i] ^ x[yPos + i];
      A2_BUF[i + 1] = x[xPos + i + 1] ^ x[yPos + i + 1];
      A2_BUF[i + 2] = x[xPos + i + 2] ^ x[yPos + i + 2];
      A2_BUF[i + 3] = x[xPos + i + 3] ^ x[yPos + i + 3];
    }
    P(0, 256);
    P(32, 260);
    P(64, 264);
    P(96, 268);
    P(128, 272);
    P(160, 276);
    P(192, 280);
    P(224, 284);
    P(256, 512);
    P(288, 516);
    P(320, 520);
    P(352, 524);
    P(384, 528);
    P(416, 532);
    P(448, 536);
    P(480, 540);
    if (xorOut) {
      for (let i = 0; i < 256; i += 4) {
        x[outPos + i] ^= A2_BUF[i] ^ A2_BUF[512 + i];
        x[outPos + i + 1] ^= A2_BUF[i + 1] ^ A2_BUF[513 + i];
        x[outPos + i + 2] ^= A2_BUF[i + 2] ^ A2_BUF[514 + i];
        x[outPos + i + 3] ^= A2_BUF[i + 3] ^ A2_BUF[515 + i];
      }
    } else {
      for (let i = 0; i < 256; i += 4) {
        x[outPos + i] = A2_BUF[i] ^ A2_BUF[512 + i];
        x[outPos + i + 1] = A2_BUF[i + 1] ^ A2_BUF[513 + i];
        x[outPos + i + 2] = A2_BUF[i + 2] ^ A2_BUF[514 + i];
        x[outPos + i + 3] = A2_BUF[i + 3] ^ A2_BUF[515 + i];
      }
    }
  }
  function Hp(A, dkLen) {
    const A8 = u8(A);
    const T = new Uint32Array(1);
    const T8 = u8(T);
    T[0] = swap8IfBE(dkLen);
    const first = blake2b.create({ dkLen: Math.min(dkLen, 64) });
    let V;
    try {
      V = first.update(T8).update(A8).digest();
    } catch (error) {
      first.destroy();
      throw error;
    }
    if (dkLen <= 64)
      return V;
    let out;
    try {
      out = new Uint8Array(dkLen);
      out.set(V.subarray(0, 32));
      let pos = 32;
      const init = blake2b.create();
      const Vh = blake2b.create();
      try {
        for (; dkLen - pos > 64; pos += 32) {
          init._cloneInto(Vh).update(V).digestInto(V);
          out.set(V.subarray(0, 32), pos);
        }
      } finally {
        Vh.destroy();
        init.destroy();
      }
      const last = blake2b.create({ dkLen: dkLen - pos });
      try {
        last.update(V).digestInto(out.subarray(pos));
      } finally {
        last.destroy();
      }
      return out;
    } catch (error) {
      if (out)
        clean2(out);
      throw error;
    } finally {
      clean2(V, T);
    }
  }
  function indexAlpha(r, s, laneLen, segmentLen, index, randL, sameLane = false) {
    let area;
    if (r === 0) {
      if (s === 0)
        area = index - 1;
      else if (sameLane)
        area = s * segmentLen + index - 1;
      else
        area = s * segmentLen + (index == 0 ? -1 : 0);
    } else if (sameLane)
      area = laneLen - segmentLen + index - 1;
    else
      area = laneLen - segmentLen + (index == 0 ? -1 : 0);
    const startPos = r !== 0 && s !== ARGON2_SYNC_POINTS - 1 ? (s + 1) * segmentLen : 0;
    const randLow = Math.imul(randL, randL);
    const randHigh = (randL * randL - (randLow >>> 0)) * 23283064365386963e-26 + 0.5 >>> 0;
    const areaLow = Math.imul(area, randHigh);
    const areaHigh = (area * randHigh - (areaLow >>> 0)) * 23283064365386963e-26 + 0.5 | 0;
    const pos = startPos + (area - 1 - areaHigh);
    return pos >= laneLen ? pos - laneLen : pos;
  }
  function isU32(num) {
    return Number.isSafeInteger(num) && num >= 0 && num < maxUint32;
  }
  function argon2Opts(opts = {}) {
    opts = checkOpts2({}, opts, "opts", ARGON2_KEYS);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), {
      t: 3,
      m: ARGON2_DEFAULT_MEMORY,
      p: 1,
      version: 19,
      dkLen: 32,
      maxmem: ARGON2_DEFAULT_MAXMEM,
      asyncTick: 10
    });
    for (let [k, v] of Object.entries(opts))
      if (v !== void 0)
        merged[k] = v;
    const { dkLen, p, m, t, version, onProgress, asyncTick } = merged;
    anumber2(dkLen, "dkLen");
    anumber2(p, "p");
    anumber2(m, "m");
    anumber2(t, "t");
    if (!isU32(dkLen) || dkLen < 4)
      throw new RangeError('"dkLen" must be 4..');
    _checkOutputLength(dkLen, "dkLen");
    if (!isU32(p) || p < 1 || p >= Math.pow(2, 24))
      throw new RangeError('"p" must be 1..2^24');
    if (!isU32(m))
      throw new RangeError('"m" must be 0..2^32');
    if (!isU32(t) || t < 1)
      throw new RangeError('"t" (iterations) must be 1..2^32');
    if (onProgress !== void 0 && typeof onProgress !== "function")
      throw new TypeError('"onProgress" must be a function');
    anumber2(asyncTick, "asyncTick");
    if (!isU32(m) || m < 8 * p)
      throw new RangeError('"m" (memory) must be at least 8*p bytes');
    anumber2(version, "version");
    if (version !== 16 && version !== 19)
      throw new RangeError('"version" must be 0x10 or 0x13, got ' + version);
    return merged;
  }
  function argon2InitialHash(password, salt, type, opts) {
    const ownedInputs = [];
    const BUF = new Uint32Array(1);
    const BUF8 = u8(BUF);
    let h;
    let H0;
    let succeeded = false;
    const rememberOwned = (input, bytes) => {
      if (typeof input === "string")
        ownedInputs.push(bytes);
      return bytes;
    };
    try {
      const passwordBytes = rememberOwned(password, kdfInputToBytes(password, "password"));
      const saltBytes = rememberOwned(salt, kdfInputToBytes(salt, "salt"));
      if (!isU32(passwordBytes.length))
        throw new RangeError('"password" must be less of length 1..4Gb');
      if (!isU32(saltBytes.length) || saltBytes.length < 8)
        throw new RangeError('"salt" must be of length 8..4Gb');
      if (!Object.values(AT).includes(type))
        throw new Error('"type" was invalid');
      let { p, dkLen, m, t, version, key, personalization, maxmem, onProgress, asyncTick } = argon2Opts(opts);
      const keyInput = key;
      key = rememberOwned(keyInput, abytesOrZero(keyInput, "key"));
      const personalizationInput = personalization;
      personalization = rememberOwned(personalizationInput, abytesOrZero(personalizationInput, "personalization"));
      if (!isU32(key.length))
        throw new RangeError('"key" must be of length 0..4Gb');
      if (!isU32(personalization.length))
        throw new RangeError('"personalization" must be of length 0..4Gb');
      h = blake2b.create();
      for (let item of [p, dkLen, m, t, version, type]) {
        BUF[0] = swap8IfBE(item);
        h.update(BUF8);
      }
      for (let i of [passwordBytes, saltBytes, key, personalization]) {
        BUF[0] = swap8IfBE(i.length);
        h.update(BUF8).update(i);
      }
      H0 = new Uint32Array(18);
      h.digestInto(u8(H0));
      succeeded = true;
      return { H0, p, dkLen, m, t, version, maxmem, onProgress, asyncTick };
    } finally {
      if (h)
        h.destroy();
      clean2(BUF, ...ownedInputs);
      if (!succeeded && H0)
        clean2(H0);
    }
  }
  function argon2Init(password, salt, type, opts) {
    const { H0, p, dkLen, m, t, version, maxmem, onProgress, asyncTick } = argon2InitialHash(password, salt, type, opts);
    let B;
    try {
      const lanes = p;
      const mP = 4 * p * Math.floor(m / (ARGON2_SYNC_POINTS * p));
      const laneLen = Math.floor(mP / p);
      const segmentLen = Math.floor(laneLen / ARGON2_SYNC_POINTS);
      const memUsed = mP * 1024;
      anumber2(maxmem, "maxmem");
      if (!isU32(maxmem))
        throw new RangeError('"maxmem" expected <2**32, got ' + maxmem);
      if (memUsed > maxmem)
        throw new RangeError('"maxmem" limit was hit: memUsed(mP*1024)=' + memUsed + ", maxmem=" + maxmem);
      if (dkLen > maxmem)
        throw new RangeError('"maxmem" limit was hit: dkLen=' + dkLen + ", maxmem=" + maxmem);
      B = new Int32Array(memUsed / 4);
      for (let l = 0; l < p; l++) {
        const i = 256 * laneLen * l;
        H0[17] = swap8IfBE(l);
        for (let j = 0; j < 2; j++) {
          H0[16] = swap8IfBE(j);
          const block2 = Hp(H0, 1024);
          try {
            B.set(swap32IfBE2(u322(block2)), i + j * 256);
          } finally {
            clean2(block2);
          }
        }
      }
      let perBlock;
      if (onProgress) {
        const totalBlock = t * ARGON2_SYNC_POINTS * p * segmentLen - 2 * p;
        const callbackPer = Math.max(Math.floor(totalBlock / 1e4), 1);
        let blockCnt = 0;
        perBlock = () => {
          blockCnt++;
          if (onProgress && (!(blockCnt % callbackPer) || blockCnt === totalBlock))
            onProgress(blockCnt / totalBlock);
        };
      }
      return { type, mP, p, t, version, B, laneLen, lanes, segmentLen, dkLen, perBlock, asyncTick };
    } catch (error) {
      if (B)
        clean2(B);
      throw error;
    } finally {
      clean2(H0);
    }
  }
  function argon2Output(B, p, laneLen, dkLen) {
    const B_final = new Uint32Array(256);
    try {
      for (let l = 0; l < p; l++)
        for (let j = 0; j < 256; j++)
          B_final[j] ^= B[256 * (laneLen * l + laneLen - 1) + j];
      return Hp(swap32IfBE2(B_final), dkLen);
    } finally {
      clean2(B_final);
    }
  }
  async function argon2Async(type, password, salt, opts) {
    const address = new Int32Array(4 * 256);
    const ctx = argon2Init(password, salt, type, opts);
    const { mP, p, t, version, B, laneLen, lanes, segmentLen, perBlock, asyncTick } = ctx;
    try {
      address[256 + 6] = mP;
      address[256 + 8] = t;
      address[256 + 10] = type;
      let ts = Date.now();
      for (let r = 0; r < t; r++) {
        const xorOut = r > 0 && version === 19;
        address[256 + 0] = r;
        for (let s = 0; s < ARGON2_SYNC_POINTS; s++) {
          address[256 + 4] = s;
          const dataIndependent = type == AT.Argon2i || type == AT.Argon2id && r === 0 && s < 2;
          for (let l = 0; l < p; l++) {
            address[256 + 2] = l;
            address[256 + 12] = 0;
            let startPos = 0;
            if (r === 0 && s === 0) {
              startPos = 2;
              if (dataIndependent) {
                address[256 + 12]++;
                block(address, 256, 2 * 256, 3 * 256, false);
                block(address, 3 * 256, 2 * 256, 0, false);
              }
            }
            const laneStart = l * laneLen;
            const laneEnd = laneStart + laneLen - 1;
            let offset = laneStart + s * segmentLen + startPos;
            let prev = offset === laneStart ? laneEnd : offset - 1;
            for (let index = startPos; index < segmentLen; index++, offset++) {
              if (perBlock) {
                clean2(A2_BUF);
                perBlock();
              }
              let randL, randH;
              if (dataIndependent) {
                const i128 = index & 127;
                if (i128 === 0) {
                  address[256 + 12]++;
                  block(address, 256, 2 * 256, 3 * 256, false);
                  block(address, 3 * 256, 2 * 256, 0, false);
                }
                randL = address[2 * i128] >>> 0;
                randH = address[2 * i128 + 1] >>> 0;
              } else {
                const T = 256 * prev;
                randL = B[T] >>> 0;
                randH = B[T + 1] >>> 0;
              }
              const refLane = r === 0 && s === 0 ? l : lanes === 1 ? 0 : randH % lanes;
              const refPos = indexAlpha(r, s, laneLen, segmentLen, index, randL, refLane === l);
              const refBlock = laneLen * refLane + refPos;
              block(B, 256 * prev, 256 * refBlock, offset * 256, xorOut);
              prev = offset;
              const diff = Date.now() - ts;
              if (diff >= 0 && diff < asyncTick)
                continue;
              clean2(A2_BUF);
              await nextTick();
              ts = Date.now();
            }
          }
        }
      }
      return argon2Output(B, p, laneLen, ctx.dkLen);
    } finally {
      clean2(A2_BUF, address, B);
    }
  }
  var AT, ARGON2_SYNC_POINTS, abytesOrZero, A2_BUF, fHi, maxUint32, ARGON2_DEFAULT_MEMORY, ARGON2_DEFAULT_MAXMEM, ARGON2_KEYS, argon2idAsync;
  var init_argon2 = __esm({
    "node_modules/@noble/hashes/argon2.js"() {
      init_blake2();
      init_utils2();
      AT = { Argon2d: 0, Argon2i: 1, Argon2id: 2 };
      ARGON2_SYNC_POINTS = 4;
      abytesOrZero = (buf, errorTitle = "") => {
        if (buf === void 0)
          return Uint8Array.of();
        return kdfInputToBytes(buf, errorTitle);
      };
      A2_BUF = /* @__PURE__ */ new Int32Array(768);
      fHi = (a, b, rl) => ((a >>> 0) + 0.5) * 4656612873077393e-25 * ((b >>> 0) + 0.5) - (rl ^ -2147483648) * 23283064365386963e-26 | 0;
      maxUint32 = 4294967296;
      ARGON2_DEFAULT_MEMORY = 1048576;
      ARGON2_DEFAULT_MAXMEM = 1073741824;
      ARGON2_KEYS = [
        "t",
        "m",
        "p",
        "version",
        "key",
        "personalization",
        "dkLen",
        "asyncTick",
        "maxmem",
        "onProgress"
      ];
      argon2idAsync = (password, salt, opts = {}) => argon2Async(AT.Argon2id, password, salt, opts);
    }
  });

  // node_modules/@noble/hashes/hmac.js
  var _HMAC, hmac;
  var init_hmac = __esm({
    "node_modules/@noble/hashes/hmac.js"() {
      init_utils2();
      _HMAC = class {
        oHash;
        iHash;
        blockLen;
        outputLen;
        canXOF = false;
        finished = false;
        destroyed = false;
        constructor(hash, key) {
          ahash(hash);
          abytes2(key, void 0, "key");
          this.iHash = hash.create();
          if (typeof this.iHash.update !== "function")
            throw new Error("expected Hash instance");
          this.blockLen = this.iHash.blockLen;
          this.outputLen = this.iHash.outputLen;
          const blockLen = this.blockLen;
          const pad = new Uint8Array(blockLen);
          let hashedKey;
          let oHash;
          try {
            if (key.length > blockLen) {
              const keyHash = hash.create();
              try {
                hashedKey = new Uint8Array(_checkOutputLength(keyHash.outputLen));
                keyHash.update(key).digestInto(hashedKey);
              } finally {
                keyHash.destroy();
              }
            }
            pad.set(hashedKey ?? key);
            for (let i = 0; i < pad.length; i++)
              pad[i] ^= 54;
            this.iHash.update(pad);
            this.oHash = oHash = hash.create();
            for (let i = 0; i < pad.length; i++)
              pad[i] ^= 54 ^ 92;
            oHash.update(pad);
          } catch (error) {
            this.iHash.destroy();
            oHash?.destroy();
            throw error;
          } finally {
            clean2(pad);
            if (hashedKey)
              clean2(hashedKey);
          }
        }
        update(buf) {
          aexists(this);
          this.iHash.update(buf);
          return this;
        }
        digestInto(out) {
          aexists(this);
          aoutput(out, this);
          this.finished = true;
          const buf = out.subarray(0, this.outputLen);
          this.iHash.digestInto(buf);
          this.oHash.update(buf);
          this.oHash.digestInto(buf);
          this.destroy();
        }
        digest() {
          aexists(this);
          return _digestOutput(this);
        }
        _cloneInto(to) {
          const existing = to;
          to ||= Object.create(Object.getPrototypeOf(this), {});
          const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
          to = to;
          to.finished = finished;
          to.destroyed = destroyed;
          to.blockLen = blockLen;
          to.outputLen = outputLen;
          to.canXOF = canXOF;
          to.oHash = oHash._cloneInto(existing?.oHash);
          to.iHash = iHash._cloneInto(existing?.iHash);
          return to;
        }
        clone() {
          return this._cloneInto();
        }
        destroy() {
          this.destroyed = true;
          this.oHash.destroy();
          this.iHash.destroy();
        }
      };
      hmac = /* @__PURE__ */ (() => {
        const hmac_ = ((hash, key, message) => _hashOnce(new _HMAC(hash, key), message));
        hmac_.create = (hash, key) => new _HMAC(hash, key);
        return hmac_;
      })();
    }
  });

  // node_modules/@noble/hashes/hkdf.js
  function expand(hash, prk, info, length = 32, _recycled) {
    ahash(hash);
    anumber2(length, "length");
    abytes2(prk, void 0, "prk");
    const olen = hash.outputLen;
    if (prk.length < olen)
      throw new Error('"prk" must be at least HashLen octets');
    if (length > 255 * olen)
      throw new Error("Length must be <= 255*HashLen");
    const blocks = Math.ceil(length / olen);
    if (info === void 0)
      info = EMPTY_BUFFER;
    else
      abytes2(info, void 0, "info");
    if (!blocks) {
      if (_recycled)
        clean2(prk);
      return new Uint8Array();
    }
    const okm = _recycled && blocks === 1 ? prk : new Uint8Array(blocks * olen);
    const { iHash, oHash } = hmac.create(hash, prk);
    const T = _recycled ? prk : new Uint8Array(olen);
    const worker = blocks > 1 ? _recycled?.iHash || hash.create() : void 0;
    for (let counter = 0; counter < blocks - 1; counter++) {
      HKDF_COUNTER[0] = counter + 1;
      const iWork = iHash._cloneInto(worker);
      if (counter)
        iWork.update(T);
      iWork.update(info).update(HKDF_COUNTER).digestInto(T);
      oHash._cloneInto(worker).update(T).digestInto(T);
      okm.set(T, olen * counter);
    }
    HKDF_COUNTER[0] = blocks;
    if (blocks > 1)
      iHash.update(T);
    iHash.update(info).update(HKDF_COUNTER).digestInto(T);
    oHash.update(T).digestInto(T);
    okm.set(T, olen * (blocks - 1));
    iHash.destroy();
    oHash.destroy();
    worker?.destroy();
    if (T !== okm)
      clean2(T);
    clean2(HKDF_COUNTER);
    if (length === okm.length)
      return okm;
    const res = okm.slice(0, length);
    clean2(okm);
    return res;
  }
  var HKDF_COUNTER, EMPTY_BUFFER, hkdf;
  var init_hkdf = __esm({
    "node_modules/@noble/hashes/hkdf.js"() {
      init_hmac();
      init_utils2();
      HKDF_COUNTER = /* @__PURE__ */ Uint8Array.of(0);
      EMPTY_BUFFER = /* @__PURE__ */ Uint8Array.of();
      hkdf = (hash, ikm, salt, info, length) => {
        ahash(hash);
        anumber2(length, "length");
        if (salt === void 0)
          salt = new Uint8Array(hash.outputLen);
        const HMAC = hmac.create(hash, salt).update(ikm);
        return expand(hash, HMAC.digest(), info, length, HMAC);
      };
    }
  });

  // node_modules/@noble/hashes/sha2.js
  function setBig32(out, pos, word) {
    out[pos] = word >>> 24;
    out[pos + 1] = word >>> 16;
    out[pos + 2] = word >>> 8;
    out[pos + 3] = word;
  }
  function sha256Compress(S, W) {
    let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F = S[5], G = S[6], H = S[7];
    let T1 = 0, T2 = 0;
    for (let i = 0; i < 64; i += 2) {
      const j = i & 15;
      let w0 = W[j];
      if (i >= 16) {
        const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
        w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j] = w0;
      }
      T1 = ((H + SHA256_K[i] | 0) + w0 | 0) + (G ^ E & (F ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
      const j1 = i + 1 & 15;
      let w1 = W[j1];
      if (i >= 16) {
        const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
        w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
        W[j1] = w1;
      }
      T1 = ((H + SHA256_K[i + 1] | 0) + w1 | 0) + (G ^ E & (F ^ G)) | 0;
      T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
      T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
      H = G;
      G = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    S[0] = A + S[0] | 0;
    S[1] = B + S[1] | 0;
    S[2] = C + S[2] | 0;
    S[3] = D + S[3] | 0;
    S[4] = E + S[4] | 0;
    S[5] = F + S[5] | 0;
    S[6] = G + S[6] | 0;
    S[7] = H + S[7] | 0;
  }
  function sha256OneShotCore(input, len, IV, outputLen, W, S) {
    S.set(IV);
    for (let start = 0; ; start += 64) {
      const blockLen = Math.min(64, Math.max(0, len - start));
      let pos = 0;
      for (; pos + 4 <= blockLen; pos += 4) {
        const offset = start + pos;
        W[pos >>> 2] = input[offset] << 24 | input[offset + 1] << 16 | input[offset + 2] << 8 | input[offset + 3];
      }
      for (let i = pos >>> 2; i < 16; i++)
        W[i] = 0;
      let word = 0;
      let shift = 24;
      for (; pos < blockLen; pos++, shift -= 8)
        word |= input[start + pos] << shift;
      if (len >= start && blockLen < 64)
        W[pos >>> 2] = word | 128 << shift;
      const last = len - start < 56;
      if (last)
        W[15] = len * 8;
      sha256Compress(S, W);
      if (last)
        break;
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
      setBig32(out, pos, S[pos >>> 2]);
    return out;
  }
  function sha256HashOneShot(input, len, IV, outputLen) {
    const shared = !sha256OneShotBusy;
    const W = shared ? SHA256_W : new Int32Array(16);
    const S = shared ? SHA256_S : new Int32Array(8);
    if (shared)
      sha256OneShotBusy = true;
    try {
      return sha256OneShotCore(input, len, IV, outputLen, W, S);
    } finally {
      for (let i = 0; i < 16; i++)
        W[i] = 0;
      for (let i = 0; i < 8; i++)
        S[i] = 0;
      if (shared)
        sha256OneShotBusy = false;
    }
  }
  function sha256Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
  }
  var SHA256_K, SHA256_W, sha256OneShotBusy, SHA256_S, SHA2_32B, _SHA256, sha256;
  var init_sha2 = __esm({
    "node_modules/@noble/hashes/sha2.js"() {
      init_md();
      init_utils2();
      SHA256_K = /* @__PURE__ */ _primeRoots(
        /* @__PURE__ */ new Int32Array(64),
        Math.cbrt,
        -366505483
      );
      SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
      sha256OneShotBusy = false;
      SHA256_S = /* @__PURE__ */ new Int32Array(8);
      SHA2_32B = class extends HashMD {
        // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
        S;
        constructor(outputLen, IV) {
          super(64, outputLen, 8, false);
          const S = new Int32Array(8);
          S.set(IV);
          this.S = S;
        }
        get() {
          return this.S;
        }
        _cloneInto(to) {
          (to ||= new this.constructor()).S.set(this.S);
          return this._cloneIntoMeta(to);
        }
        process(view, offset) {
          for (let i = 0; i < 16; i++, offset += 4)
            SHA256_W[i] = view.getInt32(offset, false);
          sha256Compress(this.S, SHA256_W);
        }
        roundClean() {
          for (let i = 0; i < 16; i++)
            SHA256_W[i] = 0;
        }
        destroy() {
          this.destroyed = true;
          this.buffer.fill(0);
          for (let i = 0; i < 8; i++)
            this.S[i] = 0;
        }
      };
      _SHA256 = class extends SHA2_32B {
        constructor() {
          super(32, SHA256_IV);
        }
      };
      sha256 = /* @__PURE__ */ sha256Wrap(
        /* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(1)),
        SHA256_IV
      );
    }
  });

  // vault-v2.ts
  function encode(bytes) {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function decode(value, length, maxLength = 64 * 1024 + 16) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > Math.ceil(maxLength * 4 / 3)) {
      throw new Error("Invalid Base64url field.");
    }
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));
    if (binary.length > maxLength) throw new Error("Field too large.");
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    if (encode(bytes) !== value || length !== void 0 && bytes.length !== length) throw new Error("Invalid field length or encoding.");
    return bytes;
  }
  function context(label, vaultId, recordId) {
    const prefix = utf8.encode(label);
    const result = new Uint8Array(prefix.length + vaultId.length + (recordId?.length ?? 0));
    result.set(prefix);
    result.set(vaultId, prefix.length);
    if (recordId) result.set(recordId, prefix.length + vaultId.length);
    return result;
  }
  function seal(key, plaintext, aad) {
    if (key.length !== 32) throw new Error("Invalid key length.");
    const nonce = randomBytes2(24);
    return { nonce: encode(nonce), ciphertext: encode(xchacha20poly1305(key, nonce, aad).encrypt(plaintext)) };
  }
  function open(key, nonce, ciphertext, aad, maxPlaintext = 32) {
    const encrypted = decode(ciphertext, void 0, maxPlaintext + 16);
    if (encrypted.length < 16) throw new Error("Invalid ciphertext.");
    return xchacha20poly1305(key, decode(nonce, 24), aad).decrypt(encrypted);
  }
  function validateHeader(header) {
    if (header?.formatVersion !== 2 || !Number.isSafeInteger(header.revision) || header.revision < 1) throw new Error("Unsupported vault header.");
    const vaultId = decode(header.vaultId, 16);
    const pass = header.passphraseWrap;
    const recovery = header.recoveryWrap;
    if (!pass || pass.algorithm !== "xchacha20poly1305" || pass.kdf !== "argon2id-v19" || pass.memoryKiB !== KDF.memoryKiB || pass.iterations !== KDF.iterations || pass.parallelism !== KDF.parallelism || !recovery || recovery.algorithm !== "xchacha20poly1305" || recovery.kdf !== "hkdf-sha256") {
      throw new Error("Unsupported vault wrapper.");
    }
    decode(pass.salt, 16);
    decode(pass.nonce, 24);
    decode(pass.ciphertext, 48);
    decode(recovery.salt, 32);
    decode(recovery.nonce, 24);
    decode(recovery.ciphertext, 48);
    return vaultId;
  }
  async function passphraseKey(passphrase, salt) {
    if (!passphrase) throw new Error("Vault passphrase required.");
    return argon2idAsync(passphrase, salt, { m: KDF.memoryKiB, t: KDF.iterations, p: KDF.parallelism, dkLen: 32, version: 19 });
  }
  function recoveryKey(secret, salt) {
    return hkdf(sha256, secret, salt, utf8.encode("veil:v2:recovery-wrap"), 32);
  }
  async function makePassphraseWrap(passphrase, dek, vaultId) {
    const salt = randomBytes2(16);
    const key = await passphraseKey(passphrase, salt);
    try {
      const wrapped = seal(key, dek, context("veil:v2:wrap:passphrase:", vaultId));
      if (!open(key, wrapped.nonce, wrapped.ciphertext, context("veil:v2:wrap:passphrase:", vaultId)).every((byte, i) => byte === dek[i])) {
        throw new Error("Passphrase wrapper verification failed.");
      }
      return { algorithm: "xchacha20poly1305", kdf: "argon2id-v19", ...KDF, salt: encode(salt), ...wrapped };
    } finally {
      key.fill(0);
    }
  }
  async function createVaultV2(passphrase) {
    const key = randomBytes2(32);
    const vaultId = randomBytes2(16);
    const secret = randomBytes2(32);
    try {
      const passphraseWrap = await makePassphraseWrap(passphrase, key, vaultId);
      const salt = randomBytes2(32);
      const recoveryKek = recoveryKey(secret, salt);
      let recoveryWrap;
      try {
        const wrapped = seal(recoveryKek, key, context("veil:v2:wrap:recovery:", vaultId));
        if (!open(recoveryKek, wrapped.nonce, wrapped.ciphertext, context("veil:v2:wrap:recovery:", vaultId)).every((byte, i) => byte === key[i])) {
          throw new Error("Recovery wrapper verification failed.");
        }
        recoveryWrap = { algorithm: "xchacha20poly1305", kdf: "hkdf-sha256", salt: encode(salt), ...wrapped };
      } finally {
        recoveryKek.fill(0);
      }
      const header = { formatVersion: 2, vaultId: encode(vaultId), revision: 1, passphraseWrap, recoveryWrap };
      return { header, recoveryCode: encode(secret), key };
    } catch (error) {
      key.fill(0);
      throw error;
    } finally {
      secret.fill(0);
    }
  }
  async function unlockWithPassphraseV2(header, passphrase) {
    const vaultId = validateHeader(header);
    const wrap = header.passphraseWrap;
    const kek = await passphraseKey(passphrase, decode(wrap.salt, 16));
    try {
      return open(kek, wrap.nonce, wrap.ciphertext, context("veil:v2:wrap:passphrase:", vaultId));
    } finally {
      kek.fill(0);
    }
  }
  function unlockWithRecoveryV2(header, recoveryCode) {
    const vaultId = validateHeader(header);
    const secret = decode(recoveryCode, 32);
    const wrap = header.recoveryWrap;
    const kek = recoveryKey(secret, decode(wrap.salt, 32));
    try {
      return open(kek, wrap.nonce, wrap.ciphertext, context("veil:v2:wrap:recovery:", vaultId));
    } finally {
      secret.fill(0);
      kek.fill(0);
    }
  }
  async function resetPassphraseV2(header, recoveryCode, newPassphrase) {
    const vaultId = validateHeader(header);
    const key = unlockWithRecoveryV2(header, recoveryCode);
    try {
      const passphraseWrap = await makePassphraseWrap(newPassphrase, key, vaultId);
      return { ...header, passphraseWrap };
    } finally {
      key.fill(0);
    }
  }
  function encryptRecordV2(header, key, recordJson, recordId) {
    const vaultId = validateHeader(header);
    const id = recordId ? decode(recordId, 16) : randomBytes2(16);
    const plaintext = utf8.encode(recordJson);
    if (plaintext.length > MAX_RECORD_BYTES) throw new Error("Record too large.");
    const wrapped = seal(key, plaintext, context("veil:v2:record:", vaultId, id));
    return { formatVersion: 2, recordId: encode(id), ...wrapped };
  }
  function decryptRecordV2(header, key, record) {
    const vaultId = validateHeader(header);
    if (record?.formatVersion !== 2 || key.length !== 32) throw new Error("Unsupported record envelope.");
    const plaintext = open(key, record.nonce, record.ciphertext, context("veil:v2:record:", vaultId, decode(record.recordId, 16)), MAX_RECORD_BYTES);
    return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
  }
  var utf8, KDF, MAX_RECORD_BYTES;
  var init_vault_v2 = __esm({
    "vault-v2.ts"() {
      "use strict";
      init_chacha();
      init_argon2();
      init_hkdf();
      init_sha2();
      init_utils2();
      utf8 = new TextEncoder();
      KDF = { memoryKiB: 19456, iterations: 2, parallelism: 1 };
      MAX_RECORD_BYTES = 64 * 1024;
    }
  });

  // demo-form.ts
  function probeDemoForm() {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return false;
    const form = document.querySelector("#veil-demo-form");
    return Boolean(form?.querySelector('[name="username"]') && form?.querySelector('[name="password"]'));
  }
  function readDemoForm() {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return null;
    const form = document.querySelector("#veil-demo-form");
    const username = form?.querySelector('[name="username"]');
    const password = form?.querySelector('[name="password"]');
    return username && password ? { url: location.origin, username: username.value, password: password.value } : null;
  }
  function fillDemoForm(usernameValue, passwordValue) {
    if (location.origin !== "http://localhost:8080" || location.pathname !== "/demo-login.html") return false;
    const form = document.querySelector("#veil-demo-form");
    const username = form?.querySelector('[name="username"]');
    const password = form?.querySelector('[name="password"]');
    if (!username || !password) return false;
    username.value = usernameValue;
    password.value = passwordValue;
    username.dispatchEvent(new Event("input", { bubbles: true }));
    password.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }
  var init_demo_form = __esm({
    "demo-form.ts"() {
      "use strict";
    }
  });

  // auth-flow.ts
  function loginIdentityPayload(identifier, password) {
    const value = identifier.trim();
    if (!value) throw new Error("Enter an email or username.");
    return value.includes("@") ? { email: value, password } : { username: value, password };
  }
  async function fetchFromApi(url, options, fetcher) {
    try {
      return await fetcher(url, options);
    } catch {
      throw new Error(SERVER_UNAVAILABLE);
    }
  }
  function loginFailureMessage(status) {
    return status >= 500 ? SERVER_UNAVAILABLE : "Sign-in failed. Check your details.";
  }
  var SERVER_UNAVAILABLE;
  var init_auth_flow = __esm({
    "auth-flow.ts"() {
      "use strict";
      SERVER_UNAVAILABLE = "Server unavailable. Wait a moment and try again.";
    }
  });

  // session-state.ts
  function validTime(value) {
    return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
  }
  function parseSession(value) {
    if (!value || typeof value !== "object") return null;
    const record = value;
    if (typeof record.token !== "string" || !record.token || !validTime(record.apiExpiresAt)) return null;
    const session = { token: record.token, apiExpiresAt: record.apiExpiresAt };
    if (record.vault && typeof record.vault === "object") {
      const vault = record.vault;
      if (Array.isArray(vault.key) && vault.key.length === 32 && vault.key.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255) && validTime(vault.expiresAt)) {
        session.vault = { key: vault.key, expiresAt: vault.expiresAt };
      }
    }
    return session;
  }
  var SESSION_KEY, VAULT_ALARM, API_TTL_MS, VAULT_IDLE_MS, SessionState;
  var init_session_state = __esm({
    "session-state.ts"() {
      "use strict";
      SESSION_KEY = "veilSessionV1";
      VAULT_ALARM = "veilVaultIdle";
      API_TTL_MS = 5 * 60 * 1e3;
      VAULT_IDLE_MS = 2 * 60 * 1e3;
      SessionState = class {
        constructor(storage, alarms) {
          this.storage = storage;
          this.alarms = alarms;
        }
        storage;
        alarms;
        pending = Promise.resolve();
        enqueue(work) {
          const next = this.pending.then(work, work);
          this.pending = next.then(() => void 0, () => void 0);
          return next;
        }
        async read() {
          return parseSession((await this.storage.get(SESSION_KEY))[SESSION_KEY]);
        }
        async restore(now) {
          const record = await this.read();
          if (!record) return null;
          if (record.apiExpiresAt <= now) {
            await this.clearAll();
            return null;
          }
          if (record.vault && record.vault.expiresAt <= now) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
            await this.alarms.clear(VAULT_ALARM);
          }
          if (record.vault) {
            try {
              await this.alarms.create(VAULT_ALARM, { when: record.vault.expiresAt });
            } catch (error) {
              delete record.vault;
              await this.storage.set({ [SESSION_KEY]: record });
              throw error;
            }
          }
          return {
            token: record.token,
            apiExpiresAt: record.apiExpiresAt,
            key: record.vault ? new Uint8Array(record.vault.key) : null,
            vaultExpiresAt: record.vault?.expiresAt ?? null
          };
        }
        async saveLogin(token, loginStartedAt) {
          await this.alarms.clear(VAULT_ALARM);
          const apiExpiresAt = loginStartedAt + API_TTL_MS;
          await this.storage.set({ [SESSION_KEY]: { token, apiExpiresAt } });
          return apiExpiresAt;
        }
        async saveUnlock(token, key, now) {
          const record = await this.read();
          if (!record || record.token !== token || record.apiExpiresAt <= now || key.length !== 32) {
            throw new Error("API session expired. Sign in again.");
          }
          const expiresAt = now + VAULT_IDLE_MS;
          record.vault = { key: Array.from(key), expiresAt };
          await this.storage.set({ [SESSION_KEY]: record });
          try {
            await this.alarms.create(VAULT_ALARM, { when: expiresAt });
          } catch (error) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
            throw error;
          }
          return expiresAt;
        }
        async touchVault(token, activityAt) {
          return this.enqueue(() => this.touchVaultNow(token, activityAt));
        }
        async touchVaultNow(token, activityAt) {
          const record = await this.read();
          if (!record || record.token !== token || record.apiExpiresAt <= activityAt || !record.vault || record.vault.expiresAt <= activityAt) return null;
          const expiresAt = activityAt + VAULT_IDLE_MS;
          record.vault.expiresAt = expiresAt;
          await this.storage.set({ [SESSION_KEY]: record });
          await this.alarms.create(VAULT_ALARM, { when: expiresAt });
          return expiresAt;
        }
        async clearVault() {
          return this.enqueue(() => this.clearVaultNow());
        }
        async clearVaultNow() {
          const record = await this.read();
          if (record?.vault) {
            delete record.vault;
            await this.storage.set({ [SESSION_KEY]: record });
          }
          await this.alarms.clear(VAULT_ALARM);
        }
        async clearAll() {
          return this.enqueue(() => this.clearAllNow());
        }
        async clearAllNow() {
          await this.storage.remove(SESSION_KEY);
          await this.alarms.clear(VAULT_ALARM);
        }
        async expireVault(now) {
          const record = await this.read();
          if (!record?.vault) return;
          if (record.vault.expiresAt > now) {
            await this.alarms.create(VAULT_ALARM, { when: record.vault.expiresAt });
            return;
          }
          delete record.vault;
          await this.storage.set({ [SESSION_KEY]: record });
        }
      };
    }
  });

  // vault-workflow.ts
  function entryOrigin(url) {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Use an HTTP or HTTPS URL.");
    }
    return parsed.origin;
  }
  function entryMatchesOrigin(entryUrl, pageUrl) {
    return entryOrigin(entryUrl) === new URL(pageUrl).origin;
  }
  function clearVaultMemory(key, entries) {
    key?.fill(0);
    return { key: null, entries: [] };
  }
  function resetIdleLockTimer(currentTimer, unlocked, delayMs, schedule, cancel, onIdle) {
    if (currentTimer !== null) cancel(currentTimer);
    return unlocked ? schedule(onIdle, delayMs) : null;
  }
  async function runAfterConfirmation(message, confirm, action) {
    if (!confirm(message)) return false;
    await action();
    return true;
  }
  var init_vault_workflow = __esm({
    "vault-workflow.ts"() {
      "use strict";
    }
  });

  // api-config.ts
  var API_BASE_URL, LOCAL_DEMO;
  var init_api_config = __esm({
    "api-config.ts"() {
      "use strict";
      API_BASE_URL = "http://localhost:8080/api";
      LOCAL_DEMO = true;
    }
  });

  // popup.ts
  var require_popup = __commonJS({
    "popup.ts"() {
      init_vault_v2();
      init_demo_form();
      init_auth_flow();
      init_session_state();
      init_vault_workflow();
      init_api_config();
      var DEMO_URL = "http://localhost:8080/demo-login.html";
      var session = new SessionState(chrome.storage.session, chrome.alarms);
      var bearerToken = null;
      var vaultKey = null;
      var vaultSettings = null;
      var settingsLoaded = false;
      var openRecords = [];
      var editingId = null;
      var pendingRecoveryCode = null;
      var recoveryUnlockCode = null;
      var activeDemoTabId = null;
      var idleTimer = null;
      var authMode = "login";
      var vaultDeadline = null;
      var apiDeadline = null;
      var apiTimer = null;
      var restoringSession = true;
      function element(selector) {
        const found = document.querySelector(selector);
        if (!found) throw new Error("Missing popup element: " + selector);
        return found;
      }
      function status(selector, message, isError = false) {
        const target = element(selector);
        target.textContent = message;
        target.classList.toggle("is-error", Boolean(message) && isError);
      }
      function authError(message) {
        const target = element(".login-status");
        target.textContent = message;
        target.classList.toggle("is-error", Boolean(message));
      }
      function show(selector, visible) {
        element(selector).hidden = !visible;
      }
      function isVaultSettings(value) {
        if (typeof value !== "object" || value === null) return false;
        const v = value;
        return v.formatVersion === 2 && typeof v.vaultId === "string" && Number.isSafeInteger(v.revision) && typeof v.passphraseWrap === "object" && typeof v.recoveryWrap === "object";
      }
      function isStoredRecord(value) {
        if (typeof value !== "object" || value === null) return false;
        const r = value;
        return r.formatVersion === 2 && typeof r.recordId === "string" && typeof r.nonce === "string" && typeof r.ciphertext === "string" && Number.isSafeInteger(r.revision);
      }
      function isVaultEntry(value) {
        if (typeof value !== "object" || value === null) return false;
        const entry = value;
        return typeof entry.url === "string" && typeof entry.username === "string" && typeof entry.password === "string" && typeof entry.notes === "string";
      }
      function scheduleIdleTimer() {
        idleTimer = resetIdleLockTimer(
          idleTimer,
          Boolean(vaultKey),
          Math.max(0, (vaultDeadline ?? 0) - Date.now()),
          (callback, delay) => setTimeout(callback, delay),
          (timer) => clearTimeout(timer),
          () => {
            void lockVault("Vault locked after two minutes of inactivity.");
          }
        );
      }
      function onUserActivity() {
        if (apiDeadline !== null && Date.now() >= apiDeadline) {
          void requestSignInAgain();
          return;
        }
        if (!vaultKey || !bearerToken || vaultDeadline === null) return;
        const now = Date.now();
        if (now >= vaultDeadline) {
          void lockVault("Vault locked after two minutes of inactivity.");
          return;
        }
        vaultDeadline = now + VAULT_IDLE_MS;
        scheduleIdleTimer();
        void session.touchVault(bearerToken, now).then((deadline) => {
          if (deadline === null && vaultKey) void lockVault("Vault locked after two minutes of inactivity.");
        }).catch(() => {
          if (vaultKey) void lockVault("Could not keep vault unlocked.");
        });
      }
      function scheduleApiTimer() {
        if (apiTimer !== null) clearTimeout(apiTimer);
        apiTimer = apiDeadline === null ? null : setTimeout(
          () => {
            void requestSignInAgain();
          },
          Math.max(0, apiDeadline - Date.now())
        );
      }
      function clearVaultKey() {
        idleTimer = resetIdleLockTimer(
          idleTimer,
          false,
          VAULT_IDLE_MS,
          (callback, delay) => setTimeout(callback, delay),
          (timer) => clearTimeout(timer),
          () => {
            void lockVault("Vault locked after two minutes of inactivity.");
          }
        );
        vaultDeadline = null;
        const cleared = clearVaultMemory(vaultKey, openRecords);
        vaultKey = cleared.key;
        openRecords = cleared.entries;
        pendingRecoveryCode = null;
        recoveryUnlockCode = null;
        element(".recovery-output").textContent = "";
        activeDemoTabId = null;
        clearEditor();
        renderRecords();
        renderMatches();
      }
      function renderVaultState() {
        const signedIn = Boolean(bearerToken);
        const unlocked = signedIn && Boolean(vaultKey);
        show(".auth-view", !signedIn && !restoringSession);
        show(".login", !signedIn && authMode === "login");
        show(".register", !signedIn && authMode === "register");
        show(".sign-out", signedIn);
        show(".vault-view", signedIn || restoringSession);
        show(".vault-loading", restoringSession || signedIn && !settingsLoaded);
        show(".transfer-panel", signedIn && settingsLoaded);
        show(".vault-gate", signedIn && settingsLoaded && !unlocked);
        show(".create-vault", signedIn && settingsLoaded && !vaultSettings);
        show(".unlock-vault", signedIn && settingsLoaded && Boolean(vaultSettings) && !unlocked);
        show(".recover-panel", signedIn && settingsLoaded && Boolean(vaultSettings) && !unlocked);
        show(".recovery-display", Boolean(pendingRecoveryCode));
        show(".reset-passphrase", unlocked && Boolean(recoveryUnlockCode));
        show(".unlocked-vault", unlocked);
        show(".editor-panel", unlocked);
        show(".demo-panel", unlocked && LOCAL_DEMO);
      }
      function switchAuthMode(mode) {
        authMode = mode;
        authError("");
        status(".register-status", "");
        renderVaultState();
        element(mode === "login" ? "#login-identifier" : "#register-username").focus();
      }
      async function lockVault(message = "") {
        clearVaultKey();
        renderVaultState();
        status(".vault-status", message);
        await session.clearVault();
      }
      async function requestSignInAgain() {
        clearVaultKey();
        bearerToken = null;
        apiDeadline = null;
        scheduleApiTimer();
        vaultSettings = null;
        settingsLoaded = false;
        authMode = "login";
        renderVaultState();
        authError("API session expired. Sign in again.");
        status(".vault-status", "");
        await session.clearAll();
      }
      async function apiRequest(path, options = {}) {
        if (!bearerToken) throw new Error("Sign in to the API first.");
        const headers = new Headers(options.headers);
        headers.set("Authorization", "Bearer " + bearerToken);
        if (options.body) headers.set("Content-Type", "application/json");
        const response = await fetchFromApi(API_BASE_URL + path, { ...options, headers }, fetch);
        if (response.status === 401) {
          await requestSignInAgain();
          throw new Error("API session expired. Sign in again.");
        }
        if (response.status >= 500) throw new Error(SERVER_UNAVAILABLE);
        return response;
      }
      function clearEditor() {
        const form = document.querySelector(".entry-form");
        form?.reset();
        editingId = null;
        const heading = document.querySelector(".editor-heading");
        if (heading) heading.textContent = "New entry";
        const panel = document.querySelector(".editor-panel");
        if (panel) panel.open = false;
        status(".entry-status", "");
      }
      function renderRecords() {
        const list = element(".record-list");
        list.replaceChildren();
        for (const record of openRecords) {
          const row = document.createElement("li");
          row.className = "record-item";
          const details = document.createElement("div");
          details.className = "record-details";
          const title = document.createElement("strong");
          title.className = "record-title";
          title.textContent = record.entry.username;
          title.title = record.entry.username;
          const url = document.createElement("span");
          url.className = "record-url";
          url.textContent = record.entry.url;
          url.title = record.entry.url;
          details.append(title, url);
          const actions = document.createElement("div");
          actions.className = "record-actions";
          const edit = document.createElement("button");
          edit.type = "button";
          edit.textContent = "Edit";
          edit.setAttribute("aria-label", "Edit entry for " + record.entry.username);
          edit.addEventListener("click", () => editRecord(record.recordId));
          const remove = document.createElement("button");
          remove.type = "button";
          remove.textContent = "Delete";
          remove.setAttribute("aria-label", "Delete entry for " + record.entry.username);
          remove.addEventListener("click", () => {
            void deleteRecord(record.recordId);
          });
          actions.append(edit, remove);
          row.append(details, actions);
          list.append(row);
        }
        element(".record-count").textContent = openRecords.length + (openRecords.length === 1 ? " entry" : " entries");
        status(".records-status", "");
        show(".empty-records", openRecords.length === 0);
      }
      function renderMatches() {
        const select = element(".matching-record");
        select.replaceChildren();
        const matches = activeDemoTabId === null ? [] : openRecords.filter(
          (record) => entryMatchesOrigin(record.entry.url, DEMO_URL)
        );
        for (const record of matches) {
          const option = document.createElement("option");
          option.value = String(record.recordId);
          option.textContent = record.entry.username + " \u2014 " + record.entry.url;
          select.append(option);
        }
        element(".fill-demo").disabled = matches.length === 0;
        status(".demo-status", "");
      }
      async function loadRecords() {
        if (!vaultKey) return;
        const key = vaultKey;
        const settings = vaultSettings;
        if (!settings) return;
        const response = await apiRequest("/vault/records");
        if (!response.ok) throw new Error("Could not load records (HTTP " + response.status + ").");
        const data = await response.json();
        if (vaultKey !== key || vaultSettings?.vaultId !== settings.vaultId) return;
        if (!Array.isArray(data)) throw new Error("Invalid record list.");
        const decoded = data.map((item) => {
          if (!isStoredRecord(item)) throw new Error("Invalid encrypted record.");
          const entry = JSON.parse(decryptRecordV2(settings, key, item));
          if (!isVaultEntry(entry)) throw new Error("Invalid decrypted record.");
          entryOrigin(entry.url);
          return { recordId: item.recordId, revision: item.revision, entry };
        });
        if (vaultKey !== key || vaultSettings?.vaultId !== settings.vaultId) return;
        openRecords = decoded;
        renderRecords();
        await refreshDemoContext();
      }
      async function loadVaultSettings() {
        const response = await apiRequest("/vault");
        if (response.status === 404) {
          vaultSettings = null;
          settingsLoaded = true;
          renderVaultState();
          status(".vault-status", "");
          return;
        }
        if (!response.ok) throw new Error("Could not load settings (HTTP " + response.status + ").");
        const settings = await response.json();
        if (!isVaultSettings(settings)) throw new Error("Invalid vault settings from API.");
        vaultSettings = settings;
        settingsLoaded = true;
        renderVaultState();
        status(".vault-status", "");
      }
      function downloadSnapshot(snapshot, filename) {
        const url = URL.createObjectURL(new Blob([JSON.stringify(snapshot)], { type: "application/json" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 6e4);
      }
      async function exportVault() {
        try {
          const response = await apiRequest("/vault/export");
          if (!response.ok) throw new Error("Could not export vault (HTTP " + response.status + ").");
          downloadSnapshot(await response.json(), "veil-encrypted-export.json");
          status(".transfer-status", "Encrypted export downloaded. Keep an unlock secret with it.");
        } catch (error) {
          status(".transfer-status", error instanceof Error ? error.message : "Could not export vault.", true);
        }
      }
      async function openRestore() {
        try {
          await lockVault();
          await chrome.windows.create({
            url: chrome.runtime.getURL("restore.html"),
            type: "popup",
            width: 480,
            height: 590
          });
        } catch (error) {
          status(".transfer-status", error instanceof Error ? error.message : "Could not open restore tab.", true);
        }
      }
      async function activateVault(key) {
        if (!bearerToken) throw new Error("Sign in first.");
        vaultDeadline = await session.saveUnlock(bearerToken, key, Date.now());
        vaultKey = key;
        renderVaultState();
        scheduleIdleTimer();
        try {
          await loadRecords();
        } catch (error) {
          status(".records-status", error instanceof Error ? error.message : "Could not load records.", true);
        }
      }
      async function createVault(event) {
        event.preventDefault();
        if (!bearerToken) return;
        const input = element(".create-passphrase");
        const button = element(".create-vault button[type=submit]");
        button.disabled = true;
        let created = null;
        try {
          created = await createVaultV2(input.value);
          const response = await apiRequest("/vault", { method: "POST", body: JSON.stringify(created.header) });
          if (response.status === 409) {
            await loadVaultSettings();
            return;
          }
          if (response.status !== 201) throw new Error("Could not create vault (HTTP " + response.status + ").");
          vaultSettings = created.header;
          settingsLoaded = true;
          pendingRecoveryCode = created.recoveryCode;
          element(".recovery-output").textContent = created.recoveryCode;
          await activateVault(created.key);
          created = null;
          status(".vault-status", "Save the recovery code now. It will not be shown again.");
        } catch (error) {
          status(".vault-status", error instanceof Error ? error.message : "Could not create vault.", true);
        } finally {
          created?.key.fill(0);
          input.value = "";
          button.disabled = false;
          renderVaultState();
        }
      }
      async function unlockVault(event) {
        event.preventDefault();
        if (!vaultSettings || !bearerToken) return;
        const input = element(".unlock-passphrase");
        const button = element(".unlock-vault button[type=submit]");
        button.disabled = true;
        let key = null;
        try {
          key = await unlockWithPassphraseV2(vaultSettings, input.value);
          await activateVault(key);
          key = null;
          status(".vault-status", "");
        } catch {
          status(".vault-status", "Wrong vault passphrase or damaged vault header.", true);
        } finally {
          key?.fill(0);
          input.value = "";
          button.disabled = false;
        }
      }
      async function recoverVault(event) {
        event.preventDefault();
        if (!vaultSettings || !bearerToken) return;
        const input = element(".recovery-code");
        const code = input.value.trim();
        status(".recover-status", "");
        let key = null;
        try {
          key = unlockWithRecoveryV2(vaultSettings, code);
          recoveryUnlockCode = code;
          await activateVault(key);
          key = null;
          status(".vault-status", "Vault unlocked with recovery code.");
        } catch {
          recoveryUnlockCode = null;
          status(".recover-status", "Invalid recovery code or damaged vault header.", true);
        } finally {
          key?.fill(0);
          input.value = "";
          renderVaultState();
        }
      }
      async function resetPassphrase(event) {
        event.preventDefault();
        if (!vaultSettings || !recoveryUnlockCode) return;
        const first = element("#new-passphrase");
        const second = element("#confirm-passphrase");
        if (first.value !== second.value) {
          status(".vault-status", "Passphrases do not match.", true);
          return;
        }
        try {
          const replacement = await resetPassphraseV2(vaultSettings, recoveryUnlockCode, first.value);
          replacement.revision = vaultSettings.revision + 1;
          const response = await apiRequest("/vault?expectedRevision=" + vaultSettings.revision, {
            method: "PUT",
            body: JSON.stringify(replacement)
          });
          if (response.status !== 204) throw new Error(response.status === 409 ? "Vault changed. Sign in and unlock again." : "Could not replace passphrase.");
          vaultSettings = replacement;
          recoveryUnlockCode = null;
          status(".vault-status", "Vault passphrase replaced.");
        } catch (error) {
          status(".vault-status", error instanceof Error ? error.message : "Could not replace passphrase.", true);
        } finally {
          first.value = "";
          second.value = "";
          renderVaultState();
        }
      }
      async function signIn(event) {
        event.preventDefault();
        const form = element(".login");
        const button = form.querySelector("button[type=submit]");
        const fields = new FormData(form);
        const identifier = fields.get("identifier");
        const password = fields.get("password");
        if (typeof identifier !== "string" || typeof password !== "string") return;
        button.disabled = true;
        clearVaultKey();
        bearerToken = null;
        apiDeadline = null;
        scheduleApiTimer();
        vaultSettings = null;
        settingsLoaded = false;
        authError("");
        renderVaultState();
        try {
          await session.clearAll();
          const loginStartedAt = Date.now();
          const response = await fetchFromApi(API_BASE_URL + "/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(loginIdentityPayload(identifier, password))
          }, fetch);
          if (!response.ok) throw new Error(loginFailureMessage(response.status));
          const token = (await response.text()).trim();
          if (!token) throw new Error("The API returned an empty token.");
          apiDeadline = await session.saveLogin(token, loginStartedAt);
          bearerToken = token;
          scheduleApiTimer();
          form.reset();
          authError("");
          status(".vault-status", "");
          renderVaultState();
          await loadVaultSettings();
        } catch (error) {
          if (!settingsLoaded) {
            await session.clearAll();
            bearerToken = null;
            apiDeadline = null;
            scheduleApiTimer();
            vaultSettings = null;
          }
          authError(error instanceof Error ? error.message : "Could not reach the API.");
        } finally {
          button.disabled = false;
          renderVaultState();
        }
      }
      async function signOut() {
        const token = bearerToken;
        clearVaultKey();
        bearerToken = null;
        apiDeadline = null;
        scheduleApiTimer();
        vaultSettings = null;
        settingsLoaded = false;
        authMode = "login";
        renderVaultState();
        await session.clearAll();
        if (token) {
          try {
            await fetch(API_BASE_URL + "/auth/logout", {
              method: "POST",
              headers: { Authorization: "Bearer " + token }
            });
          } catch {
          }
        }
      }
      async function restoreSession() {
        try {
          const saved = await session.restore(Date.now());
          if (!saved) return;
          bearerToken = saved.token;
          apiDeadline = saved.apiExpiresAt;
          scheduleApiTimer();
          renderVaultState();
          await loadVaultSettings();
          if (saved.key && saved.vaultExpiresAt && vaultSettings && bearerToken === saved.token) {
            if (Date.now() >= saved.vaultExpiresAt) {
              await session.clearVault();
            } else {
              vaultKey = saved.key;
              vaultDeadline = saved.vaultExpiresAt;
              scheduleIdleTimer();
              try {
                await loadRecords();
              } catch (error) {
                status(".records-status", error instanceof Error ? error.message : "Could not load records.", true);
              }
            }
          } else if (saved.key) {
            await session.clearVault();
          }
        } catch (error) {
          if (bearerToken) {
            clearVaultKey();
            bearerToken = null;
            apiDeadline = null;
            scheduleApiTimer();
            vaultSettings = null;
            settingsLoaded = false;
            authError(error instanceof Error ? error.message : "Could not restore session.");
          }
          await session.clearAll();
        } finally {
          restoringSession = false;
          renderVaultState();
        }
      }
      async function registerAccount(event) {
        event.preventDefault();
        const form = element(".register");
        const button = form.querySelector("button[type=submit]");
        const fields = new FormData(form);
        const username = String(fields.get("username") ?? "").trim();
        const email = String(fields.get("email") ?? "").trim();
        const password = String(fields.get("password") ?? "");
        const confirmation = String(fields.get("confirm") ?? "");
        if (password !== confirmation) {
          status(".register-status", "Account passwords do not match.", true);
          return;
        }
        if (new TextEncoder().encode(password).length > 72) {
          status(".register-status", "Account password must be at most 72 UTF-8 bytes.", true);
          return;
        }
        button.disabled = true;
        status(".register-status", "Creating account\u2026");
        try {
          const response = await fetchFromApi(API_BASE_URL + "/auth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, email, password })
          }, fetch);
          if (response.status !== 201) {
            throw new Error(response.status >= 500 ? SERVER_UNAVAILABLE : response.status === 400 ? "Could not create account. Check details or choose another username and email." : "Could not create account (HTTP " + response.status + ").");
          }
          form.reset();
          switchAuthMode("login");
          element("#login-identifier").value = email;
          authError("");
          status(".login-status", "Account created. Sign in.");
        } catch (error) {
          status(".register-status", error instanceof Error ? error.message : "Could not create account.", true);
        } finally {
          element("#register-password").value = "";
          element("#register-confirm").value = "";
          button.disabled = false;
        }
      }
      function editRecord(id) {
        const record = openRecords.find((item) => item.recordId === id);
        if (!record) return;
        element(".editor-panel").open = true;
        editingId = id;
        element(".entry-url").value = record.entry.url;
        element(".entry-username").value = record.entry.username;
        element(".entry-password").value = record.entry.password;
        element(".entry-notes").value = record.entry.notes;
        element(".editor-heading").textContent = "Edit entry";
        element(".entry-url").focus();
      }
      async function saveRecord(event) {
        event.preventDefault();
        if (!vaultKey) return;
        const entry = {
          url: element(".entry-url").value.trim(),
          username: element(".entry-username").value,
          password: element(".entry-password").value,
          notes: element(".entry-notes").value
        };
        try {
          entryOrigin(entry.url);
        } catch {
          status(".entry-status", "Enter a valid HTTP or HTTPS URL.", true);
          return;
        }
        const updating = editingId !== null;
        const button = element(".entry-form button[type=submit]");
        try {
          await runAfterConfirmation(
            (updating ? "Update" : "Save") + " this synthetic entry?",
            (message) => window.confirm(message),
            async () => {
              button.disabled = true;
              try {
                const existing = updating ? openRecords.find((record) => record.recordId === editingId) : null;
                if (updating && !existing) throw new Error("Entry changed. Refresh and try again.");
                const envelope = encryptRecordV2(vaultSettings, vaultKey, JSON.stringify(entry), existing?.recordId);
                const recordPath = updating ? "/vault/records/" + editingId + "?vaultId=" + vaultSettings.vaultId + "&expectedRevision=" + existing.revision : "/vault/records?vaultId=" + vaultSettings.vaultId;
                const response = await apiRequest(recordPath, {
                  method: updating ? "PUT" : "POST",
                  body: JSON.stringify(envelope)
                });
                if (response.status !== (updating ? 204 : 201)) {
                  throw new Error("Could not save entry (HTTP " + response.status + ").");
                }
                clearEditor();
                await loadVaultSettings();
                await loadRecords();
                status(".entry-status", updating ? "Updated." : "Saved.");
              } finally {
                button.disabled = false;
              }
            }
          );
        } catch (error) {
          status(".entry-status", error instanceof Error ? error.message : "Could not save entry.", true);
        }
      }
      async function deleteRecord(id) {
        if (!vaultKey) return;
        try {
          await runAfterConfirmation("Delete this synthetic entry?", (message) => window.confirm(message), async () => {
            const existing = openRecords.find((record) => record.recordId === id);
            if (!existing) throw new Error("Entry changed. Refresh and try again.");
            const response = await apiRequest("/vault/records/" + id + "?vaultId=" + vaultSettings.vaultId + "&expectedRevision=" + existing.revision, { method: "DELETE" });
            if (response.status !== 204) throw new Error("Could not delete entry.");
            if (editingId === id) clearEditor();
            await loadVaultSettings();
            await loadRecords();
            status(".entry-status", "Deleted.");
          });
        } catch (error) {
          status(".entry-status", error instanceof Error ? error.message : "Could not delete entry.", true);
        }
      }
      async function demoTabId() {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id || !tab.url) return null;
        const url = new URL(tab.url);
        if (url.origin !== new URL(DEMO_URL).origin || url.pathname !== "/demo-login.html") return null;
        const [probe] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: probeDemoForm });
        return probe?.result === true ? tab.id : null;
      }
      async function refreshDemoContext() {
        if (!LOCAL_DEMO) return;
        activeDemoTabId = null;
        try {
          activeDemoTabId = await demoTabId();
        } catch {
        }
        renderMatches();
      }
      async function captureDemoForm() {
        if (!vaultKey) return;
        try {
          const tabId = await demoTabId();
          if (!vaultKey) return;
          if (tabId === null) throw new Error("Open the local demo login page first.");
          const [result] = await chrome.scripting.executeScript({ target: { tabId }, func: readDemoForm });
          if (!vaultKey) return;
          const data = result?.result;
          if (!data || typeof data !== "object") throw new Error("Demo form unavailable.");
          const fields = data;
          if (typeof fields.url !== "string" || typeof fields.username !== "string" || typeof fields.password !== "string" || !fields.username || !fields.password) throw new Error("Enter synthetic values in both demo fields.");
          const existing = openRecords.find((record) => entryOrigin(record.entry.url) === fields.url && record.entry.username === fields.username);
          element(".editor-panel").open = true;
          editingId = existing?.recordId ?? null;
          element(".entry-url").value = fields.url;
          element(".entry-username").value = fields.username;
          element(".entry-password").value = fields.password;
          element(".entry-notes").value = existing?.entry.notes ?? "";
          element(".editor-heading").textContent = existing ? "Review update" : "Review new entry";
          status(".entry-status", "");
        } catch (error) {
          status(".demo-status", error instanceof Error ? error.message : "Could not read demo form.", true);
        }
      }
      async function fillSelectedDemo() {
        if (!vaultKey) return;
        const id = element(".matching-record").value;
        const record = openRecords.find((item) => item.recordId === id);
        try {
          const tabId = await demoTabId();
          if (!vaultKey) return;
          if (!record || tabId === null || !entryMatchesOrigin(record.entry.url, DEMO_URL)) {
            status(".demo-status", "No exact-origin entry is available.", true);
            return;
          }
          const [result] = await chrome.scripting.executeScript({
            target: { tabId },
            func: fillDemoForm,
            args: [record.entry.username, record.entry.password]
          });
          status(".demo-status", result?.result === true ? "Filled." : "Could not fill demo form.", result?.result !== true);
        } catch {
          status(".demo-status", "Could not access the demo form.", true);
        }
      }
      document.addEventListener("DOMContentLoaded", () => {
        renderVaultState();
        renderRecords();
        renderMatches();
        element(".login").addEventListener("submit", (event) => {
          void signIn(event);
        });
        element(".register").addEventListener("submit", (event) => {
          void registerAccount(event);
        });
        element(".show-register").addEventListener("click", () => switchAuthMode("register"));
        element(".show-login").addEventListener("click", () => switchAuthMode("login"));
        element(".create-vault").addEventListener("submit", (event) => {
          void createVault(event);
        });
        element(".unlock-vault").addEventListener("submit", (event) => {
          void unlockVault(event);
        });
        element(".recover-vault").addEventListener("submit", (event) => {
          void recoverVault(event);
        });
        element(".reset-passphrase-form").addEventListener("submit", (event) => {
          void resetPassphrase(event);
        });
        element(".dismiss-recovery").addEventListener("click", () => {
          pendingRecoveryCode = null;
          element(".recovery-output").textContent = "";
          renderVaultState();
        });
        element(".export-vault").addEventListener("click", () => {
          void exportVault();
        });
        element(".open-restore").addEventListener("click", () => {
          void openRestore();
        });
        element(".entry-form").addEventListener("submit", (event) => {
          void saveRecord(event);
        });
        element(".lock-vault").addEventListener("click", () => {
          void lockVault();
        });
        element(".sign-out").addEventListener("click", () => {
          void signOut();
        });
        element(".clear-editor").addEventListener("click", clearEditor);
        element(".refresh-records").addEventListener("click", () => {
          void loadRecords().catch((error) => status(".records-status", error instanceof Error ? error.message : "Could not load records.", true));
        });
        element(".refresh-demo").addEventListener("click", () => {
          void refreshDemoContext();
        });
        element(".capture-demo").addEventListener("click", () => {
          void captureDemoForm();
        });
        element(".fill-demo").addEventListener("click", () => {
          void fillSelectedDemo();
        });
        document.addEventListener("pointerdown", onUserActivity);
        document.addEventListener("keydown", onUserActivity);
        void restoreSession();
      });
    }
  });
  require_popup();
})();
/*! Bundled license information:

@noble/ciphers/utils.js:
  (*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) *)
*/
