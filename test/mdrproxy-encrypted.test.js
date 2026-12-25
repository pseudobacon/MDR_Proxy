'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const { encryptedXML } = require('../mdrproxy.js')
const { AESdecipher, getHash } = require('../sony-crypto.js')

test('encryptedXML produces a verifiable Sony header + body', async () => {
  const out = await encryptedXML('HP002', 'MDRID30130', '<InformationFile/>')
  const sep = out.indexOf('\n\n')
  assert.ok(sep > 0)
  const header = out.slice(0, sep).toString()
  const m = header.match(/digest:(?<digest>\w+)/)
  assert.ok(m)
  const decrypted = AESdecipher(out.slice(sep + 2))
  // encryptedXML pads with spaces to a 32-byte multiple; digest is over padded data
  const hash = getHash('sha1', getHash('sha1', decrypted) + 'MDRID30130' + 'HP002')
  assert.equal(hash, m.groups.digest)
  assert.ok(decrypted.trimEnd().includes('<InformationFile/>'))
})
