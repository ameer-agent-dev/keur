import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, canonicalSha256, sha256Hex } from '../src/canonical-json.js';

describe('canonicalJson', () => {
  it('produces identical output regardless of top-level and nested object key order', () => {
    const a = { z: 1, a: { d: true, b: [3, { y: '2', x: '1' }] }, m: null };
    const b = { m: null, a: { b: [3, { x: '1', y: '2' }], d: true }, z: 1 };

    assert.equal(canonicalJson(a), canonicalJson(b));
    assert.equal(canonicalJson(a), '{"a":{"b":[3,{"x":"1","y":"2"}],"d":true},"m":null,"z":1}');
  });

  it('preserves array order while sorting keys inside array objects', () => {
    const first = [{ b: 1, a: 2 }, { d: 3, c: 4 }];
    const second = [{ d: 3, c: 4 }, { b: 1, a: 2 }];

    assert.equal(canonicalJson(first), '[{"a":2,"b":1},{"c":4,"d":3}]');
    assert.notEqual(canonicalJson(first), canonicalJson(second));
  });

  it('omits undefined object properties just like JSON.stringify', () => {
    const obj = { b: undefined, a: 1 };
    assert.equal(canonicalJson(obj), '{"a":1}');
  });

  it('produces deterministic SHA-256 hashes for semantically equal objects', () => {
    const a = { second: 'b', first: 'a' };
    const b = { first: 'a', second: 'b' };

    assert.equal(canonicalSha256(a), canonicalSha256(b));
    assert.equal(canonicalSha256(a), sha256Hex('{"first":"a","second":"b"}'));
    assert.equal(canonicalSha256(a).length, 64);
  });
});
