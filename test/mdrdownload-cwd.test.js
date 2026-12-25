'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('fs')
const os = require('os')
const path = require('path')
const { spawnSync } = require('child_process')

test('mdrdownload resolves state from __dirname, not CWD', () => {
  const appDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mdr-app-'))
  const runDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mdr-cwd-'))
  try {
    for (const f of ['mdrdownload.js', 'sony-crypto.js']) {
      fs.copyFileSync(path.join(__dirname, '..', f), path.join(appDir, f))
    }
    fs.writeFileSync(path.join(appDir, 'mdrdownload.json'), '{"data":{},"lastID":2853}')
    const res = spawnSync(process.execPath, [path.join(appDir, 'mdrdownload.js')], {
      cwd: runDir,
      env: { ...process.env, MDR_SCAN_IDS: 'false' },
      encoding: 'utf8',
      timeout: 30000,
    })
    assert.equal(res.status, 0, res.stderr)
    assert.ok(fs.existsSync(path.join(appDir, 'firmware')))
    const state = JSON.parse(fs.readFileSync(path.join(appDir, 'mdrdownload.json'), 'utf8'))
    assert.equal(state.lastID, 2853)
    assert.equal(fs.existsSync(path.join(runDir, 'mdrdownload.json')), false)
    assert.equal(fs.existsSync(path.join(runDir, 'firmware')), false)
  } finally {
    fs.rmSync(appDir, { recursive: true, force: true })
    fs.rmSync(runDir, { recursive: true, force: true })
  }
})
