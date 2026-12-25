import { createCipheriv, createDecipheriv, createHash } from 'crypto'

// Sony info.xml uses AES-128-ECB (two known keys) and DES-EDE3 (zero key).
// Kept in one pure module so all three entry points share one implementation
// and the ciphers can be unit-tested without network or side effects.
export const AES_KEY = Buffer.from('4fa27999ffd08b1fe4d260d57b6d3c17', 'hex')
export const AES_GM_KEY = Buffer.from('73e84a54d05837a8acdc5d9e2d652b97', 'hex')

export function getHash(algorithm: string, data: string | Buffer): string {
  return createHash(algorithm).update(data).digest('hex')
}

// Backwards-compatible alias: mdr.ts / mdrdownload.ts used the lowercase name.
export const gethash = getHash

export function AESdecipher(cryptedData: Buffer, GM = false): string {
  const decipher = createDecipheriv('aes-128-ecb', GM ? AES_GM_KEY : AES_KEY, '')
  decipher.setAutoPadding(false)
  return Buffer.concat([decipher.update(cryptedData), decipher.final()]).toString()
}

export function AESencipher(plainData: Buffer): Buffer {
  const encipher = createCipheriv('aes-128-ecb', AES_KEY, '')
  encipher.setAutoPadding(false)
  return Buffer.concat([encipher.update(plainData), encipher.final()])
}

export function DESdecipher(cryptedData: Buffer): string {
  const decipher = createDecipheriv('des-ede3', Buffer.alloc(24), '')
  decipher.setAutoPadding(false)
  return Buffer.concat([decipher.update(cryptedData), decipher.final()]).toString()
}
