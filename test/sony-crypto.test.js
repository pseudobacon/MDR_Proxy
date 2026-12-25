'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('crypto')
const { AESdecipher, AESencipher, AES_KEY, AES_GM_KEY, DESdecipher, getHash } = require('../sony-crypto.js')

function encrypt(cipher, key, data) {
  const c = crypto.createCipheriv(cipher, key, '')
  c.setAutoPadding(false)
  return Buffer.concat([c.update(data), c.final()])
}

test('getHash known vector', () => {
  assert.equal(getHash('sha1', 'abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d')
})

test('AESdecipher / AESencipher round-trip (standard key)', () => {
  const plain = Buffer.alloc(32, ' ')
  plain.write('hello mdr')
  assert.equal(AESdecipher(AESencipher(plain)), plain.toString())
  assert.equal(AESdecipher(encrypt('aes-128-ecb', AES_KEY, plain)), plain.toString())
})

test('AESdecipher GM key', () => {
  const plain = Buffer.alloc(32, ' ')
  plain.write('gm variant')
  assert.equal(AESdecipher(encrypt('aes-128-ecb', AES_GM_KEY, plain), true), plain.toString())
})

test('DESdecipher zero key', () => {
  const plain = Buffer.alloc(8, ' ')
  plain.write('des')
  assert.equal(DESdecipher(encrypt('des-ede3', Buffer.alloc(24), plain)), plain.toString())
})
